//! The slot of a zone, the commit and the wake: the merge of a hint, the sender of a slot, a wake
//! that is gone, the bound of the slots across sets of new zones, and the life of a slot across a
//! reload.

use super::*;

/// NOERROR to `ask` from `sender` over UDP.
async fn taken(service: &DnsService, ask: &Ask, sender: &str) -> bool {
    let got = answer(service, ask, sender, Transport::Udp).await;
    got.map(|got| got.rcode()) == Some(Rcode::NOERROR)
}

/// The one slot of `wake`, taken.
fn one(wake: &NotifyWake) -> Notified {
    let mut taken = wake.take();
    assert_eq!(taken.len(), 1, "{taken:?}");
    taken.remove(0)
}

fn at(primary: &str) -> Option<SocketAddr> {
    Some(SocketAddr::new(primary.parse().unwrap(), 53))
}

/// Put `zones` in force at `revision`.
fn reloaded(service: &DnsService, revision: u64, zones: Vec<Zone>) {
    service.reload(Revision::new(revision), settings_of(zones));
}

/// A hint other than the serial of the copy sets the check, and the held serial after it does not
/// clear it. Break: let a held hint clear the check.
#[tokio::test]
async fn a_differing_hint_then_the_held_one_leads_to_one_check() {
    let (service, wake) = serving(standard());
    assert!(taken(&service, &Ask::of("copy.test").hint(8), PRIMARY).await);
    assert!(taken(&service, &Ask::of("copy.test").hint(7), PRIMARY).await);
    let slot = one(&wake);
    assert!(slot.check());
    assert_eq!(slot.sender(), at(PRIMARY));
}

/// The control: the serial of the copy alone sets nothing, and makes no slot, though the NOTIFY
/// gets NOERROR and its wake.
#[tokio::test]
async fn the_held_hint_alone_leads_to_no_check() {
    let (service, wake) = serving(standard());
    assert!(taken(&service, &Ask::of("copy.test").hint(7), PRIMARY).await);
    assert_eq!(wake.pending(), 1);
    assert_eq!(wake.take(), []);
}

/// A NOTIFY with no hint sets the check.
#[tokio::test]
async fn no_hint_leads_to_a_check() {
    let (service, wake) = serving(standard());
    assert!(taken(&service, &Ask::of("copy.test"), PRIMARY).await);
    assert!(one(&wake).check());
}

/// A secondary with no copy holds no serial, so any hint sets the check.
#[tokio::test]
async fn an_unloaded_secondary_takes_any_hint_as_new() {
    let (service, wake) = serving(standard());
    assert!(taken(&service, &Ask::of("corp.test").hint(1), PRIMARY).await);
    assert!(one(&wake).check());
}

/// A stopped copy compares the hint with the serial that it holds: the held serial sets nothing,
/// and another sets the check.
#[tokio::test]
async fn a_stopped_copy_compares_the_hint_with_its_held_serial() {
    let stopped = loaded("copy.test", 7, &[PRIMARY]).with_stopped(Arc::from("expired"));
    let (service, wake) = serving(vec![stopped]);
    assert!(taken(&service, &Ask::of("copy.test").hint(7), PRIMARY).await);
    assert_eq!(wake.take(), []);
    assert!(taken(&service, &Ask::of("copy.test").hint(8), PRIMARY).await);
    assert!(one(&wake).check());
}

/// The first primary whose NOTIFY set the check stays the sender. A primary whose NOTIFY set
/// nothing names no sender, so the next primary that sets the check is the sender.
#[tokio::test]
async fn the_first_primary_that_set_check_stays_the_sender() {
    let two = || loaded("two.test", 7, &["192.0.2.53", "192.0.2.54"]);
    let (service, wake) = serving(vec![two()]);
    assert!(taken(&service, &Ask::of("two.test"), "192.0.2.54").await);
    assert!(taken(&service, &Ask::of("two.test"), "192.0.2.53").await);
    assert_eq!(one(&wake).sender(), at("192.0.2.54"));
    assert!(taken(&service, &Ask::of("two.test").hint(7), "192.0.2.53").await);
    assert!(taken(&service, &Ask::of("two.test").hint(9), "192.0.2.54").await);
    assert_eq!(one(&wake).sender(), at("192.0.2.54"));
}

/// A sender inside `notify_from` sets the check and names no sender, and the primary after it is
/// the sender.
#[tokio::test]
async fn a_sender_inside_notify_from_alone_names_no_sender() {
    let (service, wake) = serving(standard());
    assert!(taken(&service, &Ask::of("own.test"), INSIDE).await);
    let slot = one(&wake);
    assert!(slot.check());
    assert_eq!(slot.sender(), None);
    assert!(taken(&service, &Ask::of("own.test"), INSIDE).await);
    assert!(taken(&service, &Ask::of("own.test"), PRIMARY).await);
    assert_eq!(one(&wake).sender(), at(PRIMARY));
}

/// With the end of the refresh gone, a NOTIFY that every rule allows gets no answer over UDP or
/// TCP, so its primary sends it again. The control is `the_primary_gets_noerror_and_one_wake`.
/// Break: answer before the commit.
#[tokio::test]
async fn with_the_wake_gone_an_allowed_notify_gets_no_answer() {
    let (service, wake) = serving(standard());
    drop(wake);
    for transport in [Transport::Udp, Transport::Tcp] {
        let got = answer(&service, &Ask::of("corp.test"), PRIMARY, transport).await;
        assert!(got.is_none(), "{transport:?}");
    }
}

/// A receiver that closes between the first look at the wake and its send: the send fails, and
/// the NOTIFY gets no answer.
#[tokio::test]
async fn a_receiver_that_closes_before_the_send_gets_no_answer() {
    let (notifies, wake) = Notifies::new();
    let service = DnsService::new()
        .built_with(settings_of(standard()))
        .with_notifies(notifies.clone());
    notifies.run_between(move || drop(wake));
    let got = answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Tcp).await;
    assert!(got.is_none());
}

/// A thousand NOTIFY to a refresh that does not wake leave one slot and one wake. A stand-in of
/// the refresh then takes the one check, and a later NOTIFY gives one wake again. Break: a channel
/// with a queue in place of the watch, and a thousand wakes wait.
#[tokio::test]
async fn a_thousand_notify_leave_one_slot_and_one_pending_wake() {
    let (service, mut wake) = serving(standard());
    for serial in 1_000..2_000 {
        assert!(taken(&service, &Ask::of("corp.test").hint(serial), PRIMARY).await);
    }
    assert_eq!(wake.pending(), 1);
    assert_eq!(wake.held(), 1);
    wake.woken().await.unwrap();
    assert_eq!(wake.pending(), 0);
    let slot = one(&wake);
    assert!(slot.check());
    assert!(taken(&service, &Ask::of("corp.test").hint(5), PRIMARY).await);
    assert_eq!(wake.pending(), 1);
}

/// At the bound of a take. A NOTIFY that commits after the wake and before the take is in that
/// take, and its own wake leads to an empty take. A NOTIFY after the take wakes again, and the
/// next take holds it. So no slot waits without a wake.
#[tokio::test]
async fn a_notify_on_each_side_of_a_take_is_taken_once() {
    let (service, mut wake) = serving(standard());
    assert!(taken(&service, &Ask::of("corp.test"), PRIMARY).await);
    wake.woken().await.unwrap();
    assert!(taken(&service, &Ask::of("own.test"), PRIMARY).await);
    assert_eq!(wake.take().len(), 2);
    wake.woken().await.unwrap();
    assert_eq!(wake.take(), []);
    assert_eq!(wake.pending(), 0);
    assert!(taken(&service, &Ask::of("corp.test"), PRIMARY).await);
    assert_eq!(wake.pending(), 1);
    wake.woken().await.unwrap();
    assert_eq!(one(&wake).zone().as_str(), "corp-test");
}

/// Sets of 200 new secondaries, one after the other, each notified whole with no take: every
/// NOTIFY of the last set still gets NOERROR, and the slots stay at [`MAX_SLOTS`] at most. Break:
/// take nothing out at the bound, and the third set is refused.
#[tokio::test]
async fn slots_stay_bounded_across_sets_of_new_zone_ids() {
    let (service, wake) = serving(Vec::new());
    for revision in 1..=4u64 {
        let apexes: Vec<String> = (0..zone::MAX_ZONES)
            .map(|n| format!("z{revision}n{n}.test"))
            .collect();
        let zones = apexes
            .iter()
            .map(|apex| secondary(apex, &[PRIMARY], None))
            .collect();
        reloaded(&service, revision, zones);
        for apex in &apexes {
            assert!(taken(&service, &Ask::of(apex), PRIMARY).await, "{apex}");
        }
        assert!(wake.held() <= MAX_SLOTS, "{}", wake.held());
    }
}

/// The room at the bound takes out the slots of older revisions whose zone the set does not hold
/// as a secondary at the same apex, and never a slot of a newer revision.
#[test]
fn the_room_at_the_bound_keeps_newer_slots_and_live_secondaries() {
    let zones = Zones::new(
        vec![secondary("live.test", &[PRIMARY], None)],
        zone::Served::Upstream,
    )
    .unwrap();
    let slot = |apex: &str| Slot {
        apex: Name::from_text(apex).unwrap(),
        check: true,
        sender: None,
    };
    let mut slots = HashMap::new();
    slots.insert((id_of("live.test"), Revision::new(1)), slot("live.test"));
    slots.insert((id_of("gone.test"), Revision::new(1)), slot("gone.test"));
    slots.insert((id_of("new.test"), Revision::new(9)), slot("new.test"));
    slots.insert((id_of("live.test"), Revision::new(2)), slot("moved.test"));
    assert!(room(&mut slots, &zones, Revision::new(5)));
    let mut kept: Vec<String> = slots.values().map(|slot| slot.apex.to_string()).collect();
    kept.sort();
    assert_eq!(kept, ["live.test.", "new.test."]);
}

/// A reload that replaces the primary: the slot of the revision before folds into the slot of the
/// new revision, and its sender, no longer a primary, goes. The old primary is a stranger now.
/// Break: keep the sender of a folded slot whatever the primaries, and the slot names 192.0.2.53.
#[tokio::test]
async fn a_reload_that_replaces_the_primary_drops_the_old_sender() {
    let (service, wake) = serving(Vec::new());
    reloaded(&service, 1, vec![secondary("corp.test", &[PRIMARY], None)]);
    assert!(taken(&service, &Ask::of("corp.test"), PRIMARY).await);
    reloaded(
        &service,
        2,
        vec![secondary("corp.test", &["192.0.2.54"], None)],
    );
    let refused = answer(&service, &Ask::of("corp.test"), PRIMARY, Transport::Tcp).await;
    assert_eq!(refused.map(|no| no.rcode()), Some(Rcode::REFUSED));
    assert!(taken(&service, &Ask::of("corp.test"), ZONES_HOST).await);
    let slot = one(&wake);
    assert_eq!(slot.revision(), Revision::new(2));
    assert!(slot.check());
    assert_eq!(slot.sender(), None);
}

/// A change of the primaries that keeps the old one: the folded slot keeps its sender, the first
/// primary that set the check.
#[tokio::test]
async fn a_change_of_primary_between_two_notify_keeps_a_sender_that_is_still_one() {
    let (service, wake) = serving(Vec::new());
    reloaded(&service, 1, vec![loaded("copy.test", 7, &[PRIMARY])]);
    assert!(taken(&service, &Ask::of("copy.test"), PRIMARY).await);
    reloaded(
        &service,
        2,
        vec![loaded("copy.test", 7, &["192.0.2.54", PRIMARY])],
    );
    assert!(taken(&service, &Ask::of("copy.test").hint(8), "192.0.2.54").await);
    let slot = one(&wake);
    assert_eq!(slot.revision(), Revision::new(2));
    assert_eq!(slot.sender(), at(PRIMARY));
}

/// A reload that moves the primary to another port of its host: the folded slot keeps its sender,
/// now the primary at its new port, as a NOTIFY names the host. So the NOTIFY of another primary
/// after it does not take its place. Break: keep a folded sender only at its old port (the slot
/// names 192.0.2.54).
#[tokio::test]
async fn a_reload_that_moves_the_port_of_the_primary_keeps_its_sender() {
    let (service, wake) = serving(Vec::new());
    reloaded(&service, 1, vec![secondary("corp.test", &[PRIMARY], None)]);
    assert!(taken(&service, &Ask::of("corp.test"), PRIMARY).await);
    let moved = SocketAddr::new(PRIMARY.parse().unwrap(), 853);
    let other = SocketAddr::new("192.0.2.54".parse().unwrap(), 53);
    let notifiers = Notifiers::new(vec![other, moved], None);
    let zone = Zone::unloaded(id_of("corp.test"), Name::from_text("corp.test").unwrap())
        .with_overrides(Overrides::default().with_notifiers(notifiers));
    reloaded(&service, 2, vec![zone]);
    assert!(taken(&service, &Ask::of("corp.test"), "192.0.2.54").await);
    let slot = one(&wake);
    assert_eq!(slot.revision(), Revision::new(2));
    assert_eq!(slot.sender(), Some(moved));
}

/// A zone removed and made again under the same id at another apex is another life: the slot of
/// the old apex goes, and a NOTIFY at the new apex that sets nothing makes no slot. Break: fold a
/// slot of another apex, and the take holds the check of the old life.
#[tokio::test]
async fn a_remove_and_remake_at_the_same_id_drops_the_slot_of_the_old_life() {
    let (service, wake) = serving(Vec::new());
    reloaded(&service, 1, vec![secondary("corp.test", &[PRIMARY], None)]);
    assert!(taken(&service, &Ask::of("corp.test"), PRIMARY).await);
    let remade = Zone::read(
        id_of("corp.test"),
        Name::from_text("other.test").unwrap(),
        "$TTL 300\n@ IN SOA ns.other.test. admin.other.test. ( 7 3600 600 604800 300 )\n\
         @ IN NS ns.other.test.\nns IN A 192.0.2.7\n",
    )
    .unwrap()
    .with_overrides(Overrides::default().with_notifiers(Some(notifiers(&[PRIMARY], None))));
    reloaded(&service, 2, vec![remade]);
    assert!(taken(&service, &Ask::of("other.test").hint(7), PRIMARY).await);
    assert_eq!(wake.take(), []);
}
