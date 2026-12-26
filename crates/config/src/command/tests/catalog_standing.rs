//! The tests of the standing of a catalog plan that drive a manager.

use super::*;
use tadoru_core::zone_folder::DIR;

use settings::zones::META;

/// The write path of a revision refuses a `[[forward]]` inside a member, naming
/// `forward[0].suffix`, and takes one beside it. Break: pass no forward at the judge of a revision.
#[test]
fn a_revision_with_a_forward_in_a_member_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| crate::roots::Decided {
        path: dir.path().join(name),
        source: crate::roots::Source::Flag,
    };
    let roots = crate::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    crate::prepare(&roots).unwrap();
    let manager = crate::ConfigManager::open(&roots).unwrap();
    let create = |id: &str, content: &str| crate::Payload::CreateFile {
        path: Path::new(DIR).join(id).join(META),
        content: String::from(content),
    };
    submitted(
        &manager,
        "set",
        crate::Payload::Batch(vec![create("catalog", CATALOG), create("shop", MEMBER)]),
        100,
    )
    .expect("a catalog and its member");
    let forward = |suffix: &str| crate::Payload::ReplaceFile {
        path: std::path::PathBuf::from(settings::server::FILE),
        content: forward_at(suffix),
    };
    let refused = submitted(&manager, "in", forward("x.shop.partner.example"), 200)
        .expect_err("a forward in a member");
    let said = refused.to_string();
    assert!(said.contains("forward[0].suffix"), "{said}");
    assert!(
        said.contains("a member of the secondary catalog zone catalog"),
        "{said}"
    );
    // The control: a forward beside the member lands.
    submitted(&manager, "beside", forward("partner2.example"), 300).expect("a forward beside it");
}

/// A command submitted at `now` that writes `payload`, from the API.
fn submitted(
    manager: &crate::ConfigManager,
    name: &str,
    payload: crate::Payload,
    now: i64,
) -> Result<crate::Applied, crate::CommandError> {
    let command = crate::Command {
        id: crate::CommandId::new(name).unwrap(),
        origin: tadoru_core::ChangeOrigin::Api {
            user: String::from("operator"),
        },
        authority: tadoru_core::rights::Authority::Socket,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload,
    };
    manager.submit(command, UnixSeconds::new(now))
}

/// The secondary catalog zone `catalog` at catalog.partner.example.
const CATALOG: &str = "name = \"catalog.partner.example\"\nkind = \"secondary_catalog\"\n\
                       primaries = [\"10.0.0.4\"]\nmember_names = [\"partner.example\"]\n";

/// A member of `catalog` at shop.partner.example.
const MEMBER: &str = "name = \"shop.partner.example\"\nkind = \"secondary\"\n\
                      member_of = \"catalog\"\nmember_label = \"xcagvnti\"\n";

/// A `server.toml` with one forward at `suffix`.
fn forward_at(suffix: &str) -> String {
    format!("[[forward]]\nsuffix = \"{suffix}\"\nto = [\"192.168.1.1\"]\n")
}
