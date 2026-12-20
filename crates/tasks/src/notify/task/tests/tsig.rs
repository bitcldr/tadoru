//! The task signs the NOTIFY of a zone that names a key, with the key set that the secret task
//! publishes, and sends nothing for a zone whose key the set does not hold. A fake secondary judges
//! each request with the check of the server side, `tadoru_core::tsig::judge`, and signs its reply
//! with `Signed::sign`. TSIG reads the wall clock, not the paused clock of the runtime, so a pass of
//! paused time moves no Time Signed. The denial comes first in each test.

use arc_swap::ArcSwap;
use tadoru_core::tsig::{Judged, Replays, TsigAlgorithm};
use tadoru_core::{Transport, TsigKey};

use super::*;

const SECRET: &[u8] = b"the secret of a test, 32 octets.";

fn key_name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn key(text: &str) -> TsigKey {
    TsigKey::new(&key_name(text), TsigAlgorithm::HmacSha256, SECRET).unwrap()
}

/// A key set of the keys `names`.
fn keys(names: &[&str]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    for name in names {
        keys.add(key(name)).unwrap();
    }
    keys
}

/// The handle of the key set that the secret task publishes, holding `names`.
fn served(names: &[&str]) -> Arc<ArcSwap<TsigKeys>> {
    Arc::new(ArcSwap::from_pointee(keys(names)))
}

/// How the signed fake answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Says {
    /// A reply signed by the key of the request, where it holds that key.
    Signed,
    /// A NOERROR with no TSIG record.
    Unsigned,
    Silent,
}

/// One NOTIFY that the signed fake got: its serial, and the key that signed it, where the fake
/// judged it signed by a key that it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Heard {
    serial: Option<u32>,
    key: Option<String>,
}

/// A fake secondary on `127.0.0.1` that holds `holds` and answers as `says` reads at each
/// request.
struct Signing {
    address: SocketAddr,
    heard: mpsc::UnboundedReceiver<Heard>,
    says: Arc<std::sync::Mutex<Says>>,
    /// The keys that the fake holds, which a test can change.
    held: Arc<std::sync::Mutex<TsigKeys>>,
}

impl Signing {
    async fn new(holds: &[&str], says: Says) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let (seen, heard) = mpsc::unbounded_channel();
        let held = Arc::new(std::sync::Mutex::new(keys(holds)));
        let holding = Arc::clone(&held);
        let says = Arc::new(std::sync::Mutex::new(says));
        let saying = Arc::clone(&says);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
                let wire = buffer[..len].to_vec();
                let request = Received::read(&wire).expect("a NOTIFY that reads");
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let judged = tadoru_core::tsig::judge(
                    &wire,
                    &holding.lock().unwrap(),
                    &Replays::new(),
                    Transport::Udp,
                    now,
                );
                let signed = match judged {
                    Judged::Signed(signed) => Some(signed),
                    _ => None,
                };
                let _ = seen.send(Heard {
                    serial: request.serial().map(Serial::value),
                    key: signed
                        .as_ref()
                        .map(|signed| settings::transfer::shown_key(signed.key().name())),
                });
                let says = *saying.lock().unwrap();
                let mut answer = reply(
                    signed.as_ref().map_or(&wire[..], |s| s.request()),
                    [0xa4, 0],
                );
                match (says, &signed) {
                    (Says::Silent, _) => continue,
                    (Says::Signed, Some(signed)) => signed.sign(&mut answer, now).unwrap(),
                    _ => {}
                }
                socket.send_to(&answer, from).await.unwrap();
            }
        });
        Self {
            address,
            heard,
            says,
            held,
        }
    }

    fn says(&self, says: Says) {
        *self.says.lock().unwrap() = says;
    }

    /// The fake holds `keys` from now on.
    fn holds(&self, keys: TsigKeys) {
        *self.held.lock().unwrap() = keys;
    }

    fn heard(&mut self) -> Vec<Heard> {
        std::iter::from_fn(|| self.heard.try_recv().ok()).collect()
    }
}

/// `zone` with its notify list `targets`, and its own `notify_key` where `key` names one.
fn keyed(zone: Zone, targets: &[SocketAddr], key: Option<&str>) -> Zone {
    zone.with_overrides(
        Overrides::new(None, None, None)
            .with_notify(NotifyTargets::new(targets.to_vec()))
            .with_notify_key(key.map(key_name)),
    )
}

/// A `[zones]` whose `notify_key` is `key`.
fn signing_server(key: &str) -> settings::Server {
    let raw: settings::raw::Server =
        toml::from_str(&format!("[zones]\nnotify_key = {key:?}\n")).unwrap();
    settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
}

/// The live set of `zones` and `server`, with the key set `keys` served where there is one.
fn live_of(
    server: settings::Server,
    zones: Vec<Zone>,
    keys: Option<&Arc<ArcSwap<TsigKeys>>>,
) -> Arc<settings::Live> {
    let live = Arc::new(settings::Live::new(snapshot(1, server, zones)));
    if let Some(keys) = keys {
        live.serve_tsig_keys(Arc::clone(keys));
    }
    live
}

fn signed_by(key: &str) -> Option<String> {
    Some(String::from(key))
}

/// The denial: a zone that names a key that the set does not hold sends nothing, and neither does
/// one where no key set is served at all. No unsigned NOTIFY goes in place of a signed one. The
/// round counts `failed` and its debug line names the key. The control: the same zone with the
/// key in the set signs each send of its round, which the secondary judges signed by the key, and
/// its signed reply ends the round. A secondary zone with a copy signs its NOTIFY downstream the
/// same way. Breaks: an unsigned round where the key is missing, and no key for any round.
#[tokio::test(start_paused = true)]
async fn a_zone_signs_with_a_held_key_and_sends_nothing_without_it() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let metrics = recorder.handle();
    let _metrics = metrics::set_default_local_recorder(&recorder);
    for keys in [Some(served(&["other.example"])), None] {
        let mut secondary = Signing::new(&["notify.example"], Says::Signed).await;
        let to = [secondary.address];
        let zone = keyed(read("example", 1, ""), &to, Some("notify.example"));
        let live = live_of(settings::Server::default(), vec![zone], keys.as_ref());
        let task = started(&live);
        pass(200).await;
        assert!(secondary.heard().is_empty(), "{keys:?}: nothing goes out");
        task.abort();
    }
    let rendered = metrics.render();
    assert!(
        rendered.contains("dns_notify_rounds_total{outcome=\"failed\"} 2"),
        "{rendered}"
    );
    let missing = "sent no NOTIFY: the zone names a TSIG key that this server does not hold";
    assert_eq!(lines(&kept, "DEBUG", missing), 2, "{}", kept.text());
    assert!(
        kept.text().contains("key=notify.example"),
        "{}",
        kept.text()
    );

    let mut secondary = Signing::new(&["notify.example"], Says::Signed).await;
    let to = [secondary.address];
    let primary = keyed(read("example", 1, ""), &to, Some("notify.example"));
    let copy = keyed(read("copy", 4, ""), &to, Some("notify.example"));
    let copy =
        copy.clone().with_overrides(
            copy.overrides()
                .clone()
                .with_notifiers(zone::Notifiers::new(
                    vec!["192.0.2.1:53".parse().unwrap()],
                    None,
                )),
        );
    let keys = served(&["notify.example"]);
    let live = live_of(
        settings::Server::default(),
        vec![primary, copy],
        Some(&keys),
    );
    let _task = started(&live);
    pass(5).await;
    let mut heard = secondary.heard();
    heard.sort_by_key(|one| one.serial);
    assert_eq!(
        heard,
        [
            Heard {
                serial: Some(1),
                key: signed_by("notify.example")
            },
            Heard {
                serial: Some(4),
                key: signed_by("notify.example")
            },
        ],
        "one signed send of each zone, answered at once"
    );
    let rendered = metrics.render();
    assert!(
        rendered.contains("dns_notify_rounds_total{outcome=\"answered\"} 2"),
        "{rendered}"
    );
}

/// A zone that names no key takes the `notify_key` of `[zones]`, and a zone that names its own
/// signs with it. Break: the key of `[zones]` alone.
#[tokio::test(start_paused = true)]
async fn a_zone_takes_its_own_key_or_that_of_zones() {
    let mut secondary = Signing::new(&["all.example", "own.example"], Says::Signed).await;
    let to = [secondary.address];
    let keys = served(&["all.example", "own.example"]);
    let live = live_of(
        signing_server("all.example"),
        vec![
            keyed(read("plain", 1, ""), &to, None),
            keyed(read("own", 2, ""), &to, Some("own.example")),
        ],
        Some(&keys),
    );
    let _task = started(&live);
    pass(5).await;
    let mut heard = secondary.heard();
    heard.sort_by_key(|one| one.serial);
    assert_eq!(
        heard,
        [
            Heard {
                serial: Some(1),
                key: signed_by("all.example")
            },
            Heard {
                serial: Some(2),
                key: signed_by("own.example")
            },
        ]
    );
}

/// A secondary that answers a signed round with no TSIG record never ends it: the round runs its
/// six sends, counts `unanswered`, and logs "a peer answered without a valid signature" with the
/// reason, at warn. The next round in the same state logs at debug, a round that a signed reply
/// ends logs its answer, and the next unsigned one warns again. Break: a warn on every round.
#[tokio::test(start_paused = true)]
async fn an_unsigned_reply_warns_once_for_each_state_of_the_peer() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let mut secondary = Signing::new(&["notify.example"], Says::Unsigned).await;
    let to = [secondary.address];
    let keys = served(&["notify.example"]);
    let zone = |serial| keyed(read("example", serial, ""), &to, Some("notify.example"));
    let live = live_of(settings::Server::default(), vec![zone(1)], Some(&keys));
    let _task = started(&live);
    let line = "a peer answered without a valid signature";
    pass(200).await;
    assert_eq!(secondary.heard().len(), 6, "the round runs to its end");
    assert_eq!(lines(&kept, "WARN", line), 1, "{}", kept.text());
    assert!(
        kept.text().contains("reason=\"tsig-unsigned\""),
        "{}",
        kept.text()
    );
    assert!(
        kept.text().contains("key=\"notify.example\""),
        "{}",
        kept.text()
    );

    live.publish_zones(zones(vec![zone(2)]), |_| {});
    pass(200).await;
    assert_eq!(
        lines(&kept, "WARN", line),
        1,
        "the same state: {}",
        kept.text()
    );
    assert_eq!(lines(&kept, "DEBUG", line), 1, "{}", kept.text());

    secondary.says(Says::Signed);
    live.publish_zones(zones(vec![zone(3)]), |_| {});
    pass(5).await;
    assert_eq!(
        lines(&kept, "INFO", "notified a secondary"),
        1,
        "{}",
        kept.text()
    );

    secondary.says(Says::Unsigned);
    live.publish_zones(zones(vec![zone(4)]), |_| {});
    pass(200).await;
    assert_eq!(lines(&kept, "WARN", line), 2, "{}", kept.text());
}

/// A round whose key is missing leaves what its target said last. The secondary answers the first
/// round, the key then leaves the set for one round, and the key comes back for a round that the
/// secondary leaves unanswered. That silence is the first since the answer, so it warns. Break: a
/// missing key that marks the target as failed, which makes the silence a debug line.
#[tokio::test(start_paused = true)]
async fn a_round_of_a_missing_key_leaves_what_the_target_said() {
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::DEBUG));
    let secondary = Signing::new(&["notify.example"], Says::Signed).await;
    let to = [secondary.address];
    let keys = served(&["notify.example"]);
    let zone = |serial| keyed(read("example", serial, ""), &to, Some("notify.example"));
    let live = live_of(settings::Server::default(), vec![zone(1)], Some(&keys));
    let _task = started(&live);
    pass(5).await;
    assert_eq!(
        lines(&kept, "INFO", "notified a secondary"),
        1,
        "{}",
        kept.text()
    );

    keys.store(Arc::new(keys_of_none()));
    live.publish_zones(zones(vec![zone(2)]), |_| {});
    pass(5).await;
    let missing = "sent no NOTIFY: the zone names a TSIG key that this server does not hold";
    assert_eq!(lines(&kept, "DEBUG", missing), 1, "{}", kept.text());

    keys.store(Arc::new(self::keys(&["notify.example"])));
    secondary.says(Says::Silent);
    live.publish_zones(zones(vec![zone(3)]), |_| {});
    pass(200).await;
    let silent = "a secondary did not answer a NOTIFY";
    assert_eq!(lines(&kept, "WARN", silent), 1, "{}", kept.text());
}

fn keys_of_none() -> TsigKeys {
    TsigKeys::new()
}

/// The key of a round is fixed at its start. A revision that names a key while a round of the zone
/// runs leaves that round unsigned to its end, and the next round signs. A key that leaves the set
/// between two rounds stops the next round, and one that comes back signs the round after. Break:
/// the key set read once, at the start of the task.
#[tokio::test(start_paused = true)]
async fn the_key_of_a_round_is_fixed_at_its_start() {
    let mut secondary = Signing::new(&["notify.example"], Says::Silent).await;
    let to = [secondary.address];
    let keys = served(&["notify.example"]);
    let live = live_of(
        settings::Server::default(),
        vec![keyed(read("example", 1, ""), &to, None)],
        Some(&keys),
    );
    let _task = started(&live);
    pass(5).await;
    live.publish_zones(
        zones(vec![keyed(
            read("example", 2, ""),
            &to,
            Some("notify.example"),
        )]),
        |_| {},
    );
    pass(300).await;
    let heard = secondary.heard();
    let of = |serial| -> Vec<&Heard> {
        heard
            .iter()
            .filter(|one| one.serial == Some(serial))
            .collect()
    };
    assert_eq!(of(1).len(), 6, "{heard:?}");
    assert!(of(1).iter().all(|one| one.key.is_none()), "{heard:?}");
    assert_eq!(of(2).len(), 6, "{heard:?}");
    assert!(
        of(2)
            .iter()
            .all(|one| one.key == signed_by("notify.example")),
        "{heard:?}"
    );

    secondary.says(Says::Signed);
    keys.store(Arc::new(keys_of_none()));
    live.publish_zones(
        zones(vec![keyed(
            read("example", 3, ""),
            &to,
            Some("notify.example"),
        )]),
        |_| {},
    );
    pass(5).await;
    assert!(secondary.heard().is_empty(), "the key left the set");
    keys.store(Arc::new(self::keys(&["notify.example"])));
    live.publish_zones(
        zones(vec![keyed(
            read("example", 4, ""),
            &to,
            Some("notify.example"),
        )]),
        |_| {},
    );
    pass(5).await;
    assert_eq!(
        secondary.heard(),
        [Heard {
            serial: Some(4),
            key: signed_by("notify.example")
        }]
    );
}

/// A key set that holds `name` with the secret `secret`.
fn with_secret(name: &str, secret: &[u8]) -> TsigKeys {
    let mut keys = TsigKeys::new();
    keys.add(TsigKey::new(&key_name(name), TsigAlgorithm::HmacSha256, secret).unwrap())
        .unwrap();
    keys
}

/// A round signed by key A that the secondary leaves unanswered keeps A for each of its sends,
/// while a revision names key B and the set loses A during its waits. The next round signs with
/// B. Then the secret of B is replaced under the same name, and the round after signs with the new
/// secret, which the secondary that holds only the new secret takes. Break: the key set read once,
/// at the start of the task.
#[tokio::test(start_paused = true)]
async fn a_round_keeps_its_key_and_the_next_one_takes_the_set_of_its_start() {
    let mut secondary = Signing::new(&["a.example", "b.example"], Says::Silent).await;
    let to = [secondary.address];
    let keys = served(&["a.example", "b.example"]);
    let live = live_of(
        settings::Server::default(),
        vec![keyed(read("example", 1, ""), &to, Some("a.example"))],
        Some(&keys),
    );
    let _task = started(&live);
    pass(5).await;
    live.publish_zones(
        zones(vec![keyed(read("example", 2, ""), &to, Some("b.example"))]),
        |_| {},
    );
    keys.store(Arc::new(self::keys(&["b.example"])));
    pass(300).await;
    let heard = secondary.heard();
    let of = |serial| -> Vec<&Heard> {
        heard
            .iter()
            .filter(|one| one.serial == Some(serial))
            .collect()
    };
    assert_eq!(of(1).len(), 6, "{heard:?}");
    assert!(
        of(1).iter().all(|one| one.key == signed_by("a.example")),
        "every send of the round keeps A: {heard:?}"
    );
    assert_eq!(of(2).len(), 6, "{heard:?}");
    assert!(
        of(2).iter().all(|one| one.key == signed_by("b.example")),
        "the next round takes B: {heard:?}"
    );

    let new_secret = b"another secret of a test, 32 oct";
    keys.store(Arc::new(with_secret("b.example", new_secret)));
    secondary.holds(with_secret("b.example", new_secret));
    secondary.says(Says::Signed);
    live.publish_zones(
        zones(vec![keyed(read("example", 3, ""), &to, Some("b.example"))]),
        |_| {},
    );
    pass(5).await;
    assert_eq!(
        secondary.heard(),
        [Heard {
            serial: Some(3),
            key: signed_by("b.example")
        }],
        "the new secret under the same name signs the next round"
    );
}

/// The overrides of the members `a`, `lost` and `plain` of a secondary catalog zone, as the read of
/// a set builds them from the files, each with the notify list `to`. `[member]` names
/// `member.example` for the NOTIFY, the profile `a` names `a.example`, and the profile `lost` names
/// `lost.example`. No member names a key of its own.
fn member_overrides(to: &[SocketAddr]) -> Vec<(String, Overrides)> {
    let catalog = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                   primaries = [\"192.0.2.1\"]\nmember_names = [\"test\"]\n\
                   [member]\nnotify_key = \"member.example\"\n\
                   [[group]]\nname = \"a\"\nnotify_key = \"a.example\"\n\
                   [[group]]\nname = \"lost\"\nnotify_key = \"lost.example\"\n";
    let list: Vec<String> = to.iter().map(|to| format!("\"{to}\"")).collect();
    let member = |id: &str, group: &str| {
        format!(
            "name = \"{id}.test\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
             member_label = \"{id}\"\nmember_groups = [{group}]\nnotify = [{}]\n",
            list.join(", ")
        )
    };
    let files = [
        (
            String::from("zones/catalog/zone.toml"),
            String::from(catalog),
        ),
        (String::from("zones/a/zone.toml"), member("a", "\"a\"")),
        (
            String::from("zones/lost/zone.toml"),
            member("lost", "\"lost\""),
        ),
        (String::from("zones/plain/zone.toml"), member("plain", "")),
    ];
    let mut parts = BTreeMap::new();
    for (path, text) in &files {
        settings::zones::collect(std::path::Path::new(path), text, &mut parts).unwrap();
    }
    let zones = settings::zones::assemble(
        std::path::Path::new(""),
        parts,
        zone::Served::Upstream,
        &settings::zones::Catalogs::default(),
    )
    .unwrap();
    ["a", "lost", "plain"]
        .iter()
        .map(|id| {
            let zone = zones.iter().find(|zone| zone.id().as_str() == *id).unwrap();
            (String::from(*id), zone.overrides().clone())
        })
        .collect()
}

/// Members of a secondary catalog zone, as the read of a set builds them, each with a copy: the
/// member of the profile `a` signs its NOTIFY downstream with the key of its profile, and the
/// member of no profile with the key of `[member]`. The denial first: the member of the profile
/// `lost`, whose key the set does not hold, sends nothing, and the others send all the same.
/// Break: the task reads the key that the member's own file names, so the members send unsigned.
#[tokio::test(start_paused = true)]
async fn a_member_signs_its_notify_with_the_key_of_its_profile() {
    let mut secondary = Signing::new(
        &["a.example", "member.example", "lost.example"],
        Says::Signed,
    )
    .await;
    let to = [secondary.address];
    let keys = served(&["a.example", "member.example"]);
    let zones: Vec<Zone> = member_overrides(&to)
        .into_iter()
        .enumerate()
        .map(|(at, (id, overrides))| {
            read(&id, u32::try_from(at).unwrap() + 1, "").with_overrides(overrides)
        })
        .collect();
    let live = live_of(settings::Server::default(), zones, Some(&keys));
    let _task = started(&live);
    pass(200).await;
    let mut heard = secondary.heard();
    heard.sort_by_key(|one| one.serial);
    heard.dedup();
    assert_eq!(
        heard,
        [
            Heard {
                serial: Some(1),
                key: signed_by("a.example")
            },
            Heard {
                serial: Some(3),
                key: signed_by("member.example")
            },
        ],
        "the member of `lost` sends nothing, and the others send signed"
    );
}
