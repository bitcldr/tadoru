//! The copy that a refusal of the set of a start names: the copy that holds a refused target in
//! the set that was tried, and the copy whose directory holds the file of a check across the files.

use std::path::Path;
use std::sync::Arc;

use zone::copy::{Copy, CopyDeadline};
use zone::{Served, Zone, ZoneId, Zones};

use super::{Fate, Read, Refusal, holder_of};
use crate::command::copies::HeldCopy;
use settings::error::ConfigError;

fn name(text: &str) -> dns_proto::Name<'static> {
    dns_proto::Name::from_text(text).unwrap()
}

/// The zone that a secondary `id` at `apex` with no copy serves, on where `on`.
fn stand_in(id: &str, apex: &str, on: bool) -> Zone {
    Zone::unloaded(ZoneId::new(id).unwrap(), name(apex)).with_enabled(on)
}

/// A copy of `apex` held for the zone `id`, which serves.
fn read(id: &str, apex: &str) -> Read {
    let text = format!(
        ";tadoru secondary copy, form 1\n;serial=1\n;from=192.0.2.53:53\n\
         ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
         {apex}. 300 IN SOA ns.{apex}. admin.{apex}. 1 3600 600 604800 300\n\
         {apex}. 300 IN NS ns.{apex}.\nns.{apex}. 300 IN A 192.0.2.6\n"
    );
    let id = ZoneId::new(id).unwrap();
    let apex = dns_proto::Name::from_text(apex).unwrap();
    let copy = Copy::read(id.clone(), apex, &text).unwrap().1;
    let digest = copy.zone().digest();
    let cell = CopyDeadline::new(std::time::SystemTime::UNIX_EPOCH);
    let epoch = std::time::SystemTime::UNIX_EPOCH;
    let tcp = zone::copy::StoredOver::Known(zone::copy::CopyOver::Tcp);
    let stamp = zone::copy::CopyStamp::new("192.0.2.53:53".parse().unwrap(), tcp, epoch, epoch);
    Read {
        id,
        held: HeldCopy {
            copy: Arc::new(copy.with_deadline(&cell).with_stamp(&stamp)),
            digest,
            deadline: cell,
            stamp,
            start: None,
            key: None,
            proof: None,
            parent: None,
        },
        fate: Fate::Serves(None),
    }
}

/// A check across the files names the copy whose directory under the config root holds its file,
/// and no copy whose id is only a part of the path of the config root: a refusal that names
/// `server.toml` under a config root at `/srv/config/tadoru` names no copy `config`, so the copy is
/// not left out for it. The control: a file under `zones/config/` names the copy. Break: any part
/// of the path of the file taken as the id of a copy.
#[test]
fn a_check_across_the_files_names_a_copy_by_its_directory_alone() {
    let root = Path::new("/srv/config/tadoru");
    let copies = vec![read("other", "other.test"), read("config", "config.test")];
    let refused =
        |file: &Path| Refusal::Files(ConfigError::invalid(file, "forward", "a test refuses it"));
    let base = Zones::new(
        vec![
            stand_in("other", "other.test", true),
            stand_in("config", "config.test", true),
        ],
        Served::Locally,
    )
    .unwrap();
    let server = refused(&root.join(settings::server::FILE));
    assert_eq!(server.names(&copies, &base, root), None);
    let own = refused(&root.join(crate::ZONES_DIR).join("config").join("zone.toml"));
    assert_eq!(own.names(&copies, &base, root), Some(1));
}

/// The holder of a refused target is the zone that the lookup of the set that was tried covers it
/// with. A primary at `sub.copy.test` that holds the target, below a copy of `copy.test`, is the
/// holder, so the refusal names no copy and the copies go in one at a time. A child copy that is
/// turned off serves nothing, so its parent copy holds the target. A child copy that is stopped
/// holds its name alone, so the refusal names no copy. The control: the child copy that serves
/// holds the target. Break: the copy of the longest apex whatever covers the target, which names
/// the parent for the primary and the child that is off.
#[test]
fn the_holder_of_a_target_is_the_zone_that_covers_it_in_the_set() {
    let target = name("host.sub.copy.test");
    let primary = Zone::read(
        ZoneId::new("sub-primary").unwrap(),
        name("sub.copy.test"),
        "$TTL 300\n@ IN SOA ns admin (1 3600 600 604800 300)\n@ IN NS ns\nns IN A 192.0.2.7\n\
         host IN CNAME ns\n",
    )
    .unwrap();
    let under_primary = Zones::new(
        vec![stand_in("copy-test", "copy.test", true), primary],
        Served::Locally,
    )
    .unwrap();
    let parent = vec![read("copy-test", "copy.test")];
    assert_eq!(holder_of(&target, &under_primary, &parent), None);

    let nested = |on: bool| {
        Zones::new(
            vec![
                stand_in("copy-test", "copy.test", true),
                stand_in("sub-copy", "sub.copy.test", on),
            ],
            Served::Locally,
        )
        .unwrap()
    };
    let child = |on: bool, fate: Fate| {
        let mut child = read("sub-copy", "sub.copy.test");
        let values = stand_in("sub-copy", "sub.copy.test", on);
        child.held.copy = Arc::new(Copy::clone(&child.held.copy).with_values_of(&values));
        child.fate = fate;
        child
    };
    let both = |on: bool, fate: Fate| vec![read("copy-test", "copy.test"), child(on, fate)];
    let serves = || Fate::Serves(None);
    assert_eq!(
        holder_of(&target, &nested(true), &both(true, serves())),
        Some(1)
    );
    assert_eq!(
        holder_of(&target, &nested(false), &both(false, serves())),
        Some(0)
    );
    let stopped = Fate::Stopped(Arc::from("expired"));
    assert_eq!(
        holder_of(&target, &nested(true), &both(true, stopped)),
        None
    );
}
