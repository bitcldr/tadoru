//! Every input that ever failed the `setting_write`, `blocking_read`, `clients_read`, `list_import`
//! and `debug_bundle_config` fuzz targets, replayed under `cargo test`, and the seeds of the targets, written
//! and replayed here.
//!
//! Two layers, for the reason given in `crates/dns-proto/tests/regressions.rs`: a named test per
//! input stating what it must do, and a replay of every file so a new crash file joins by being
//! copied in.

// Tests panic on purpose: an input that will not load, or an assertion that does not hold, is a
// failure and not something to recover from.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

use settings::ConfigFile;

/// The input of the target and what it holds the edit to.
#[path = "support/setting_write.rs"]
mod setting_write;

/// The input of the target `blocking_read` and what it holds the read to.
#[path = "support/blocking_read.rs"]
mod blocking_read;

/// The input of the target `clients_read` and what it holds the read to.
#[path = "support/clients_read.rs"]
mod clients_read;

/// The input of the target `list_import` and what it holds the import to.
#[path = "support/list_import.rs"]
mod list_import;

/// The input of the target `debug_bundle_config` and what it holds the settings to.
#[path = "support/debug_bundle_config.rs"]
mod debug_bundle_config;

fn fuzz_dir(kind: &str) -> PathBuf {
    target_dir(kind, "setting_write")
}

fn target_dir(kind: &str, target: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join(kind)
        .join(target)
}

/// Every input file of `dir`, in a stable order. The README is not an input.
fn inputs(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("reading {}: {error}", dir.display()));
    let mut found = Vec::new();
    for entry in entries {
        let path = entry.expect("an entry of the directory").path();
        let name = path
            .file_name()
            .expect("a file name")
            .to_string_lossy()
            .into_owned();
        // A file of the system, such as `.DS_Store`, is not an input either.
        if !path.is_file()
            || name.starts_with('.')
            || path.extension().is_some_and(|extension| extension == "md")
        {
            continue;
        }
        found.push((name, std::fs::read(&path).expect("an input file")));
    }
    found.sort();
    found
}

/// The two blocks of `forward` that the seed of an `Unset` of them starts from.
const TWO_FORWARDS: &str = "max_retries = 3\n\n# The router.\n[[forward]]\nsuffix = \"lan\"\n\
    to = [\"192.168.1.1\"]\n\n[[forward]]\nsuffix = \"1.168.192.in-addr.arpa\"\n\
    to = [\"192.168.1.1\"]\n";

/// The two sources that the seed of an `Unset` of them starts from, one at a URL and one at a path.
const TWO_SOURCES: &str = "# lists\n[[source]]\nid = \"a\"\nurl = \"https://lists.example/a\"\n\n\
    [[source]]\nid = \"b\"\npath = \"lists/b.txt\"\n";

/// A client in a group, with a comment above each, that the seeds of `clients.toml` start from.
const CLIENTS: &str = "# the tv\n[[client]]\nname = \"tv\"\naddresses = [\"192.168.1.20\"]\n\
    group = \"kids\"\n\n# the kids\n[[group]]\nname = \"kids\"\nsources = \"all\"\n";

/// The provider that the seeds of `sign-in.toml` start from, under a comment.
const SIGN_IN: &str = "# who signs in\noutside_login_days = 7\n\n[oidc]\nname = \"Example\"\n\
    issuer = \"https://login.example/realms/home\"\nclient_id = \"tadoru\"\nclient_auth = \"post\"\n\
    scopes = [\"openid\", \"email\", \"team\"]\ngroups_claim = \"groups\"\n";

const ZONE: &str = "name = \"home.arpa\"\nkind = \"primary\"\n";

/// A secondary catalog zone with two profiles, each with a rule, and `[member]` with a rule.
const CATALOG_PROFILES: &str = "name = \"catalog.home.arpa\"\nkind = \"secondary_catalog\"\n\
                                primaries = [\"192.0.2.53\"]\nmember_names = [\"lab.home.arpa\"]\n\
                                # x\n[[group]]\nname = \"x\"\n[[group.transfer.allow]]\n\
                                from = [\"10.1.0.0/16\"]\n# y\n[[group]]\nname = \"y\"\n\
                                [[group.transfer.allow]]\nfrom = [\"10.2.0.0/16\"]\n\
                                [member]\nmin_refresh = 900\n[[member.transfer.allow]]\n\
                                from = [\"10.9.0.0/16\"]\n";

/// The same with `[member]` between a profile and its rule, which the writer refuses.
const CATALOG_INTERLEAVED: &str = "name = \"catalog.home.arpa\"\nkind = \"secondary_catalog\"\n\
                                   [[group]]\nname = \"x\"\n[member]\nmin_refresh = 900\n\
                                   [[group.transfer.allow]]\nfrom = [\"10.1.0.0/16\"]\n";

/// The bytes that `setting_write::decode` reads as this input, with the file of slot `file`.
fn encode(file: u8, text: &str, setting: &str, value: Option<&str>) -> Vec<u8> {
    let mut data = vec![file];
    data.extend_from_slice(text.as_bytes());
    data.push(0);
    data.extend_from_slice(setting.as_bytes());
    if let Some(value) = value {
        data.push(0);
        data.extend_from_slice(value.as_bytes());
    }
    data
}

/// One seed of the target: its file name, the input, and whether the edit gives a text.
struct Seed {
    name: &'static str,
    bytes: Vec<u8>,
    gives: bool,
}

/// A seed that gives a text, of the file of index `file` of `FILES`.
fn gives(name: &'static str, file: u8, text: &str, setting: &str, value: Option<&str>) -> Seed {
    let bytes = encode(file, text, setting, value);
    Seed {
        name,
        bytes,
        gives: true,
    }
}

/// A seed that the edit refuses.
fn refused(name: &'static str, file: u8, text: &str, setting: &str) -> Seed {
    Seed {
        gives: false,
        ..gives(name, file, text, setting, None)
    }
}

/// The seed `node-set-listen-device` writes an entry with a device into `listen`, which the edit
/// of the text takes. On Linux the read of the `node.toml` that it gives takes the device, and
/// elsewhere it refuses it, with the words of a device.
/// Control: `node-set-listen` reads.
#[test]
fn a_listen_entry_with_a_device_reads_on_linux_alone() {
    let read = |name: &str| {
        let bytes = std::fs::read(fuzz_dir("seeds").join(name)).expect("the seed");
        let input = setting_write::decode(&bytes).expect("it decodes");
        let written = setting_write::check(&input).expect("the edit gives a text");
        setting_write::read_node(&written).expect("a node.toml in its shape")
    };
    let read_device = read("node-set-listen-device");
    if cfg!(target_os = "linux") {
        let node = read_device.expect("a device reads on Linux");
        let written: Vec<String> = node.listen().iter().map(ToString::to_string).collect();
        assert_eq!(written, ["127.0.0.1:53@lo", "[::1]:53"]);
    } else {
        let error = read_device.expect_err("a device is refused");
        assert_eq!(error.setting.as_deref(), Some("listen"));
        assert_eq!(
            error.problem,
            "\"127.0.0.1:53@lo\" names the device \"lo\", and a listener binds to a device on \
             Linux alone. Remove the device to listen on 127.0.0.1:53"
        );
    }
    let node = read("node-set-listen").expect("an entry with no device reads");
    assert_eq!(node.listen().len(), 1);
    assert_eq!(node.listen()[0].to_string(), "127.0.0.1:53");
}

/// A valid `server.toml` whose comments hold `# max_retries = =` and `# max_retries.a = 1`.
const UNREAD_COMMENTS: &str = "max_retries = 3\n# max_retries = =\n# max_retries.a = 1\n";

/// A `node.toml` that names a user of the proxy, which the seed `node-unset-proxy-user` takes out.
const PROXY_USER: &str = "outbound_proxy_bypass = [\"lan\"]\noutbound_proxy_user = \"dns\"\n";

/// The seeds of the proxy edit the four settings, and the `node.toml` that each gives reads as
/// its edit says: the bypass list in its normal form, the kinds in their order, the user set and
/// then gone, and the proxy read. Break: drop a setting from the
/// write-back of the node, or refuse the proxy.
#[test]
fn the_seeds_of_the_proxy_read_as_their_edits() {
    let read = |name: &str| {
        let bytes = std::fs::read(fuzz_dir("seeds").join(name)).expect("the seed");
        let input = setting_write::decode(&bytes).expect("it decodes");
        let written = setting_write::check(&input).expect("the edit gives a text");
        setting_write::read_node(&written).expect("a node.toml in its shape")
    };
    let proxied = read("node-set-proxy").expect("the proxy reads");
    assert!(proxied.routes().proxy().is_some());
    let kinds = read("node-set-proxy-for").expect("the kinds read");
    assert_eq!(
        kinds.routes().kinds(),
        [
            tadoru_core::RequestKind::Forwarders,
            tadoru_core::RequestKind::Acme
        ]
    );
    let bypass = read("node-set-proxy-bypass").expect("the bypass list reads");
    let entries: Vec<String> = bypass
        .routes()
        .bypass()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(entries, ["nas.lan", "10.0.0.0/8"]);
    let user = read("node-set-proxy-user").expect("the user reads");
    assert_eq!(user.routes().user(), Some("dns"));
    let unset = read("node-unset-proxy-user").expect("the node reads");
    assert_eq!(unset.routes().user(), None);
    assert_eq!(unset.routes().bypass().len(), 1);
}

/// The two crash files of `setting_write`, the input that the fuzzer found and the five bytes of
/// text it comes down to, `==\n.=`, are each the refusal of the content of `clients.toml`. A
/// dotted key over a value that does not read panicked `toml_edit` 0.23.10, and the strict read
/// of `settings::toml_text` refuses the text first.
#[test]
fn a_dotted_key_over_a_broken_value_is_a_refusal_of_content() {
    let dir = fuzz_dir("regressions");
    for name in [
        "crash-7608c50cc9e799a250509c601ede29fb8f6c2734",
        "dotted-key-over-broken-value",
    ] {
        let bytes = std::fs::read(dir.join(name)).expect("the crash file");
        let input = setting_write::decode(&bytes).expect("it decodes");
        match setting_write::check(&input) {
            Err(error) => {
                assert_eq!(error.setting.as_deref(), Some("content"), "{name}");
                assert!(error.file.ends_with("clients.toml"), "{name}: {error}");
                assert!(
                    error.problem.contains("TOML parse error"),
                    "{name}: {error}"
                );
            }
            other => panic!("{name}: {other:?}"),
        }
    }
}

/// The seeds: the default files with a change each, and small texts.
fn seeds() -> Vec<Seed> {
    let server = ConfigFile::Server.default_text();
    let node = ConfigFile::Node.default_text();
    let blocking = ConfigFile::Blocking.default_text();
    let forward = "[{ suffix = \"lan\", to = [\"192.168.1.1\"] }]";
    let client = "[{ name = \"tv\", addresses = [\"192.168.1.20\"], group = \"kids\" }]";
    let group = "[{ name = \"kids\", sources = \"all\", mode = \"nxdomain\" }]";
    let source = "[{ id = \"ads\", url = \"https://lists.example/ads.txt\", format = \"abp\" }]";
    let kept = "#: why\nmax_retries = 4 # mine\n";
    let zone_ttl = format!("{ZONE}default_ttl = 600\n");
    let rule = "[{ from = [\"192.0.2.53\"] }]";
    let zone_dotted = format!("{ZONE}transfer.allow = []\n");
    let zone_closed = format!("{ZONE}\n# closed\n[transfer]\nallow = [] # nobody\n");
    let zone_inline = format!("{ZONE}transfer = {{ allow = [] }}\n");
    let zone_rules = format!(
        "{ZONE}\n# the secondary\n[transfer]\n\n[[transfer.allow]]\nfrom = [\"192.0.2.53\"]\n"
    );
    vec![
        gives("server-set", 0, server, "max_retries", Some("4")),
        gives(
            "server-set-table-key",
            0,
            server,
            "zones.default_ttl",
            Some("600"),
        ),
        gives("server-set-forward", 0, server, "forward", Some(forward)),
        gives("server-unset-absent", 0, server, "max_retries", None),
        gives("server-unset-forward", 0, TWO_FORWARDS, "forward", None),
        gives("server-unset-kept-comment", 0, kept, "max_retries", None),
        refused("server-unset-table", 0, "", "zones"),
        gives("node-set-name", 1, node, "name", Some("\"dns1\"")),
        gives(
            "node-set-listen",
            1,
            node,
            "listen",
            Some("[\"127.0.0.1:53\"]"),
        ),
        gives(
            "node-set-listen-device",
            1,
            node,
            "listen",
            Some("[\"127.0.0.1:53@lo\", \"[::1]:53\"]"),
        ),
        gives(
            "node-set-recursion-deny",
            1,
            node,
            "allow_recursion",
            Some("[\"10.0.0.0/8\", \"!10.1.0.0/16\", \"10.1.2.0/24\"]"),
        ),
        gives(
            "node-set-api-trust-deny",
            1,
            node,
            "api_trust",
            Some("[\"192.168.1.0/28\", \"!192.168.1.6\", \"fd00::/64\", \"!fd00::66\"]"),
        ),
        gives(
            "node-set-http-trust-deny",
            1,
            node,
            "http_trust",
            Some("[\"10.0.0.0/29\", \"!10.0.0.5\", \"fd00::/64\", \"!fd00::66\"]"),
        ),
        gives(
            "node-set-proxy",
            1,
            node,
            "outbound_proxy",
            Some("\"socks5://127.0.0.1:9050\""),
        ),
        gives(
            "node-set-proxy-for",
            1,
            node,
            "outbound_proxy_for",
            Some("[\"forwarders\", \"acme\"]"),
        ),
        gives(
            "node-set-proxy-bypass",
            1,
            node,
            "outbound_proxy_bypass",
            Some("[\"NAS.Lan.\", \"::ffff:10.0.0.0/104\"]"),
        ),
        gives(
            "node-set-proxy-user",
            1,
            node,
            "outbound_proxy_user",
            Some("\"dns\""),
        ),
        gives(
            "node-unset-proxy-user",
            1,
            PROXY_USER,
            "outbound_proxy_user",
            None,
        ),
        gives(
            "node-set-console-url",
            1,
            node,
            "console_url",
            Some("\"https://dns.example:8443\""),
        ),
        gives("sign-in-set", 7, "", "outside_login_days", Some("7")),
        gives(
            "sign-in-set-table-key",
            7,
            SIGN_IN,
            "oidc.scopes",
            Some("[\"openid\", \"groups\"]"),
        ),
        gives("sign-in-unset", 7, SIGN_IN, "oidc.groups_claim", None),
        gives("blocking-set", 2, blocking, "refresh_hours", Some("12")),
        gives(
            "blocking-set-enabled",
            2,
            blocking,
            "enabled",
            Some("false"),
        ),
        gives(
            "blocking-set-enabled-true",
            2,
            "enabled = false\n",
            "enabled",
            Some("true"),
        ),
        gives("blocking-set-source", 2, blocking, "source", Some(source)),
        gives("blocking-unset-source", 2, TWO_SOURCES, "source", None),
        gives("clients-set-client", 4, "", "client", Some(client)),
        gives("clients-set-group", 4, CLIENTS, "group", Some(group)),
        gives("clients-unset-client", 4, CLIENTS, "client", None),
        refused("clients-unset-unknown", 4, CLIENTS, "no_such_key"),
        gives("zone-set", 3, ZONE, "default_ttl", Some("600")),
        gives("zone-unset", 3, &zone_ttl, "default_ttl", None),
        refused("zone-unset-unknown", 3, ZONE, "no_such_key"),
        gives(
            "server-set-zone-transfers",
            0,
            server,
            "zones.transfer.allow",
            Some(rule),
        ),
        gives("zone-set-transfers", 3, ZONE, "transfer.allow", Some(rule)),
        gives(
            "zone-close-transfers",
            3,
            &zone_rules,
            "transfer.allow",
            Some("[]"),
        ),
        gives(
            "zone-unset-transfers",
            3,
            &zone_rules,
            "transfer.allow",
            None,
        ),
        gives(
            "zone-close-dotted",
            3,
            &zone_dotted,
            "transfer.allow",
            Some("[]"),
        ),
        gives("zone-unset-dotted", 3, &zone_dotted, "transfer.allow", None),
        gives(
            "zone-set-dotted",
            3,
            &zone_dotted,
            "transfer.allow",
            Some(rule),
        ),
        gives("zone-unset-closed", 3, &zone_closed, "transfer.allow", None),
        gives(
            "zone-set-closed",
            3,
            &zone_closed,
            "transfer.allow",
            Some(rule),
        ),
        refused("zone-unset-inline", 3, &zone_inline, "transfer.allow"),
        gives(
            "zone-set-profiles",
            3,
            CATALOG_PROFILES,
            "group",
            Some(
                "[{ name = \"y\", transfer = { allow = [{ from = [\"10.3.0.0/16\"] }] } }, \
                 { name = \"x\", transfer = {} }]",
            ),
        ),
        gives(
            "zone-set-member",
            3,
            CATALOG_PROFILES,
            "member",
            Some("{ min_refresh = 60, transfer = { allow = [] } }"),
        ),
        gives("zone-unset-member", 3, CATALOG_PROFILES, "member", None),
        refused(
            "zone-set-profiles-interleaved",
            3,
            CATALOG_INTERLEAVED,
            "group",
        ),
        // Comments that read as TOML of their own once the `#` is off, and panicked `toml_edit`
        // 0.23.10 then (`settings::toml_text`).
        gives(
            "server-unset-unread-comments",
            0,
            UNREAD_COMMENTS,
            "max_retries",
            None,
        ),
    ]
}

/// The seeds of the target, from the default files of this build: written where
/// `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to the files, which the target reads alike.
#[test]
fn seeds_are_written_and_hold() {
    let dir = fuzz_dir("seeds");
    for Seed { name, bytes, gives } in seeds() {
        let input = setting_write::decode(&bytes).expect("a seed decodes");
        let edited = setting_write::check(&input);
        assert_eq!(edited.is_ok(), gives, "{name}: {edited:?}");
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &bytes).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(bytes),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds"
        );
    }
}

/// Every file under `regressions/setting_write/` holds the rules of the target. The directory
/// holds at least one input, so this does not pass on nothing.
#[test]
fn every_regression_holds() {
    let dir = fuzz_dir("regressions");
    assert!(!inputs(&dir).is_empty(), "no input to replay");
    for (name, bytes) in inputs(&dir) {
        if let Some(input) = setting_write::decode(&bytes) {
            // A refusal is an answer; a broken rule panics, after the name of its file.
            eprintln!("replaying {name}");
            let _ = setting_write::check(&input);
        }
    }
}

/// The seeds of `blocking_read`, each with whether the check passes it: the file as it ships, a
/// file of every list, and the refusals of a parse, of a key the file does not take, and of the
/// combinations that only the check of the whole file sees.
fn blocking_seeds() -> Vec<(&'static str, String, bool)> {
    let every = "# the lists\nmode = \"address\"\nblock_v4 = \"0.0.0.0\"\nrefresh_hours = 12\n\
        bypass = [\"192.168.1.0/24\"]\n\n[[source]]\nid = \"ads\"\n\
        url = \"https://lists.example/ads.txt\"\nformat = \"abp\"\n\n[[block]]\n\
        name = \"ads.example.com\"\nnote = \"the banner\"\n\n[[allow]]\nname = \"cdn.example\"\n\n\
        [[regex]]\npattern = \"^ads[0-9]+\\\\.\"\nqtype = [\"A\", \"AAAA\"]\n\n\
        [[regex]]\npattern = \"good\"\naction = \"allow\"\n";
    let text = |text: &str| text.to_owned();
    vec![
        ("shipped", text(ConfigFile::Blocking.default_text()), true),
        ("empty", String::new(), true),
        ("every-list", text(every), true),
        ("crlf", text("# x\r\nmode = \"nodata\"\r\n"), true),
        ("unparsable", text("mode = \n"), false),
        (
            "unknown-key",
            text("[[block]]\nname = \"a.example\"\nnosuch = 1\n"),
            false,
        ),
        (
            "address-without-address",
            text("mode = \"address\"\n"),
            false,
        ),
        (
            "url-and-path",
            text("[[source]]\nid = \"a\"\nurl = \"https://a.example/\"\npath = \"a.txt\"\n"),
            false,
        ),
        (
            "allow-with-mode",
            text("[[regex]]\npattern = \"a\"\naction = \"allow\"\nmode = \"nodata\"\n"),
            false,
        ),
        (
            "allow-source",
            text("[[source]]\nid = \"fixes\"\nurl = \"https://a.example/\"\naction = \"allow\"\n"),
            true,
        ),
        (
            "allow-source-with-exceptions",
            text(
                "[[source]]\nid = \"fixes\"\nurl = \"https://a.example/\"\naction = \"allow\"\n\
                 exceptions = \"global\"\n",
            ),
            false,
        ),
        ("bad-pattern", text("[[regex]]\npattern = \"(\"\n"), false),
        (
            "regex-of-a-group",
            text("[[regex]]\npattern = \"^ads\"\ngroups = [\"default\"]\n"),
            true,
        ),
        (
            "regex-of-an-unknown-group",
            text("[[regex]]\npattern = \"^ads\"\ngroups = [\"kids\"]\n"),
            true,
        ),
    ]
}

/// The seeds of `blocking_read`: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to
/// the files, which the target reads alike.
#[test]
fn blocking_seeds_are_written_and_hold() {
    let dir = target_dir("seeds", "blocking_read");
    for (name, text, passes) in blocking_seeds() {
        let read = blocking_read::decode(text.as_bytes()).expect("a seed is text");
        assert_eq!(blocking_read::check(read), passes, "{name}");
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &text).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(text.into_bytes()),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds"
        );
    }
}

/// Every file under `regressions/blocking_read/` holds the rules of the target. The target has
/// found no crash, so the directory holds no input, and this says so rather than passing on
/// nothing.
#[test]
fn every_blocking_regression_holds() {
    let dir = target_dir("regressions", "blocking_read");
    assert!(
        inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, bytes) in inputs(&dir) {
        if let Some(text) = blocking_read::decode(&bytes) {
            eprintln!("replaying {name}");
            let _ = blocking_read::check(text);
        }
    }
}

/// The one case where the file passes and the set refuses: a pattern rule of a group that the
/// default `clients.toml` lacks. The group `default` is always there.
#[test]
fn only_an_unknown_group_parts_the_file_from_the_set() {
    let root = std::path::Path::new(blocking_read::ROOT);
    let set = |group: &str| {
        let text = format!("[[regex]]\npattern = \"^ads\"\ngroups = [\"{group}\"]\n");
        settings::check_set(root, &[("blocking.toml", text.as_str())])
    };
    assert!(set("default").is_ok());
    let refused = set("kids").expect_err("no group kids");
    assert_eq!(refused.setting.as_deref(), Some("regex[0].groups"));
}

/// The seeds of `clients_read`, each with whether the check passes it: the file as it ships, a
/// file of every list, and the refusals of a parse, of a key the file does not take, of the checks
/// of a client and of a group, and of the bounds.
fn clients_seeds() -> Vec<(&'static str, String, bool)> {
    let every = "# the house\n[[group]]\nname = \"kids\"\nsources = \"all\"\n\
        allow = [\"school.example\"]\nblock = [\"games.example.net\"]\nmode = \"address\"\n\
        block_v4 = \"192.0.2.1\"\n\n[[group]]\nname = \"default\"\nsources = []\nblocking = false\n\n\
        [[client]]\nname = \"tablet\"\naddresses = [\"192.0.2.10\", \"2001:db8::10\"]\n\
        group = \"kids\"\n\n[[client]]\nname = \"desk\"\nsubnets = [\"198.51.100.0/24\"]\n\
        arrived_on = [\"192.0.2.53\"]\n";
    let groups: String = (0..64)
        .map(|at| format!("[[group]]\nname = \"g{at}\"\nsources = \"all\"\n"))
        .collect();
    let text = |text: &str| text.to_owned();
    vec![
        ("shipped", text(ConfigFile::Clients.default_text()), true),
        ("empty", String::new(), true),
        ("every-list", text(every), true),
        (
            "crlf",
            text("# x\r\n[[client]]\r\nname = \"tv\"\r\naddresses = [\"192.0.2.4\"]"),
            true,
        ),
        ("unparsable", text("[[client]\nname = \"tv\"\n"), false),
        (
            "unknown-key",
            text("[[group]]\nname = \"kids\"\nsources = \"all\"\nnosuch = 1\n"),
            false,
        ),
        (
            "default-client",
            text("[[client]]\nname = \"default\"\naddresses = [\"192.0.2.4\"]\n"),
            false,
        ),
        ("no-selector", text("[[client]]\nname = \"tv\"\n"), false),
        (
            "unknown-group",
            text("[[client]]\nname = \"tv\"\naddresses = [\"192.0.2.4\"]\ngroup = \"nobody\"\n"),
            false,
        ),
        ("no-sources", text("[[group]]\nname = \"kids\"\n"), false),
        ("too-many-groups", groups, false),
        (
            "group-of-a-source",
            text("[[group]]\nname = \"kids\"\nsources = [\"strict\"]\n"),
            true,
        ),
    ]
}

/// The seeds of `clients_read`: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to
/// the files, which the target reads alike.
#[test]
fn clients_seeds_are_written_and_hold() {
    let dir = target_dir("seeds", "clients_read");
    for (name, text, passes) in clients_seeds() {
        let read = clients_read::decode(text.as_bytes()).expect("a seed is text");
        assert_eq!(clients_read::check(read), passes, "{name}");
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &text).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(text.into_bytes()),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds"
        );
    }
}

/// Every file under `regressions/clients_read/` holds the rules of the target. The target has
/// found no crash, so the directory holds no input, and this says so rather than passing on
/// nothing.
#[test]
fn every_clients_regression_holds() {
    let dir = target_dir("regressions", "clients_read");
    assert!(
        inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, bytes) in inputs(&dir) {
        if let Some(text) = clients_read::decode(&bytes) {
            eprintln!("replaying {name}");
            let _ = clients_read::check(text);
        }
    }
}

/// The one case where the file passes and the set refuses: a group that names a source the
/// default `blocking.toml` lacks. `all` and an empty list name none.
#[test]
fn only_a_named_source_parts_the_clients_file_from_the_set() {
    let root = std::path::Path::new(clients_read::ROOT);
    let set = |sources: &str| {
        let text = format!("[[group]]\nname = \"kids\"\nsources = {sources}\n");
        settings::check_set(root, &[("clients.toml", text.as_str())])
    };
    assert!(set("\"all\"").is_ok());
    assert!(set("[]").is_ok());
    let refused = set("[\"strict\"]").expect_err("no source strict");
    assert_eq!(refused.setting.as_deref(), Some("group.kids.sources"));
}

/// A file with a group of `all` and a group of source ids passes alone, and the set refuses it at
/// the group that names the ids, whichever of the two comes first.
#[test]
fn the_set_names_the_group_that_names_a_source() {
    let all = "[[group]]\nname = \"guests\"\nsources = \"all\"\n";
    let ids = "[[group]]\nname = \"kids\"\nsources = [\"strict\"]\n";
    for text in [format!("{all}\n{ids}"), format!("{ids}\n{all}")] {
        assert!(clients_read::check(&text), "{text}");
        let refused = settings::check_set(
            std::path::Path::new(clients_read::ROOT),
            &[("clients.toml", text.as_str())],
        )
        .expect_err("no source strict");
        assert_eq!(refused.setting.as_deref(), Some("group.kids.sources"));
    }
}

/// The seeds of `list_import`, each with what the import makes of it: names into each list in each
/// shape the file writes them, names held already, patterns with and without an address, and each
/// kind of refusal.
fn import_seeds() -> Vec<(&'static str, Vec<u8>, list_import::Verdict)> {
    use list_import::{List, Verdict, encode};
    let held_rule = "[[regex]]\npattern = \"^ads\\\\.\"\naction = \"block\"\n";
    vec![
        (
            "names-into-block",
            encode(
                List::Block,
                "mode = \"nxdomain\"\n",
                b"ads.example.com\n0.0.0.0 a.example b.example\n# a comment\n",
            ),
            Verdict::Taken { added: 3 },
        ),
        (
            "names-held",
            encode(
                List::Allow,
                "[[allow]]\nname = \"a.example\"\n",
                b"A.Example.\n",
            ),
            Verdict::Taken { added: 0 },
        ),
        (
            "names-inline",
            encode(
                List::Block,
                "block = [{ name = \"x.example\" }]\n",
                b"y.example\r\nx.example\r\n",
            ),
            Verdict::Taken { added: 1 },
        ),
        (
            "name-line-refused",
            encode(List::Block, "", b"a.example\n||b.example^$badfilter\n"),
            Verdict::Line,
        ),
        (
            "name-line-not-text",
            encode(List::Allow, "", b"a.example\n\xc3(\n"),
            Verdict::Line,
        ),
        ("names-empty", encode(List::Block, "", b""), Verdict::File),
        (
            "names-comments-alone",
            encode(List::Allow, "", b"# nothing\n\n"),
            Verdict::File,
        ),
        (
            "names-into-broken-file",
            encode(List::Block, "==\n.=", b"a.example\n"),
            Verdict::Unreadable,
        ),
        (
            "rules",
            encode(
                List::Regex,
                "block_v4 = \"0.0.0.0\"\n",
                b"# rules\n^ads\\.;querytype=A,AAAA;reply=IP\n\n^b\\.;reply=nodata;invert\n",
            ),
            Verdict::Taken { added: 2 },
        ),
        (
            "rules-held",
            encode(List::Regex, held_rule, b"^ads\\.\n"),
            Verdict::Taken { added: 0 },
        ),
        (
            "rule-line-refused",
            encode(List::Regex, "", b"^a\\.\n^b\\.;nosuch\n"),
            Verdict::Line,
        ),
        ("rules-empty", encode(List::Regex, "", b""), Verdict::File),
        (
            "rule-reply-without-address",
            encode(List::Regex, "", b"# x\n\n^a\\.;reply=IP\n"),
            Verdict::Line,
        ),
        (
            "regex-not-a-list",
            encode(List::Regex, "regex = \"keep me\"\n", b"^a\\.\n"),
            Verdict::Unreadable,
        ),
    ]
}

/// The seeds of `list_import`: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held to
/// the files, which the target reads alike.
#[test]
fn import_seeds_are_written_and_hold() {
    let dir = target_dir("seeds", "list_import");
    for (name, data, verdict) in import_seeds() {
        let input = list_import::decode(&data).expect("a seed is an input");
        assert_eq!(list_import::check(&input), verdict, "{name}");
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &data).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(data),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds"
        );
    }
}

/// Every file under `regressions/list_import/` holds the rules of the target. The target has found
/// no crash, so the directory holds no input, and this says so rather than passing on nothing.
#[test]
fn every_import_regression_holds() {
    let dir = target_dir("regressions", "list_import");
    assert!(
        inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, bytes) in inputs(&dir) {
        if let Some(input) = list_import::decode(&bytes) {
            eprintln!("replaying {name}");
            let _ = list_import::check(&input);
        }
    }
}

/// The four refusals of the whole file, through the rules of the target: an empty file into each
/// list, a list one past the bound of the entries, a file one past the bound of the patterns, and a
/// `blocking.toml` that does not read.
#[test]
fn the_four_refusals_of_the_whole_file_hold() {
    use list_import::{List, Verdict, encode};
    let check = |data: &[u8]| list_import::check(&list_import::decode(data).expect("an input"));
    for list in [List::Allow, List::Block, List::Regex] {
        assert_eq!(check(&encode(list, "", b"")), Verdict::File, "{list:?}");
    }

    let full: String = (0..settings::blocking::MAX_ENTRIES)
        .map(|at| format!("[[block]]\nname = \"n{at}.example\"\n"))
        .collect();
    assert_eq!(
        check(&encode(List::Block, &full, b"one-more.example\n")),
        Verdict::TooMany
    );
    // The same list again adds nothing, so it is no bound.
    assert_eq!(
        check(&encode(List::Block, &full, b"n7.example\n")),
        Verdict::Taken { added: 0 }
    );

    let rules: String = (0..blocklist::pattern::MAX_PATTERNS)
        .map(|at| format!("[[regex]]\npattern = \"^r{at}\\\\.\"\n"))
        .collect();
    assert_eq!(
        check(&encode(List::Regex, &rules, b"^one-more\\.\n")),
        Verdict::TooMany
    );

    for list in [List::Allow, List::Block, List::Regex] {
        let body: &[u8] = match list {
            List::Regex => b"^a\\.\n",
            _ => b"a.example\n",
        };
        assert_eq!(
            check(&encode(list, "==\n.=", body)),
            Verdict::Unreadable,
            "{list:?}"
        );
    }
}

/// The two reads of names part where the read of the route stops at the bound: 10,001 different
/// names and then a line that no import takes. The command line reads on and refuses the line, and
/// the route refuses the file as too many, and the target holds both.
#[test]
fn the_two_reads_of_names_part_past_the_bound() {
    use list_import::{List, Verdict, encode};
    let max = settings::blocking::MAX_ENTRIES;
    let mut body: String = (0..=max).map(|at| format!("n{at}.example\n")).collect();
    body.push_str("||x.example^$badfilter\n");
    let data = encode(List::Block, "", body.as_bytes());
    let input = list_import::decode(&data).expect("an input");
    assert_eq!(list_import::check(&input), Verdict::Line);
    let read = settings::list_import::distinct_names_in(body.as_bytes()).expect("a read");
    assert_eq!(read.names.len(), max + 1);
    assert!(matches!(
        settings::list_import::with_distinct_names("", settings::list_import::Which::Block, &read),
        Err(settings::list_import::Untaken::TooMany { .. })
    ));
}

/// The seeds of `debug_bundle_config`, each with the number of its file and whether the file shows
/// its settings: each file as it ships, a file of every table, and refusals of each kind.
fn bundle_seeds() -> Vec<(&'static str, u8, String, bool)> {
    let text = |text: &str| text.to_owned();
    let server = "forwarders = [\"https://dns.example/q (192.0.2.1, 2001:db8::1)\"]\n\
        resolution = \"forward\"\necs_send = \"24/56\"\n\
        rebind_inside = [\"192.168.0.0/16\", \"2001:db8:7::/56\"]\n\n[[forward]]\nsuffix = \"lan\"\n\
        to = [\"192.168.1.1\"]\ndnssec = \"insecure\"\nnote = \"the router\"\n\n[zones]\n\
        name_server = \"ns1.example\"\n\n[[zones.transfer.allow]]\nfrom = [\"192.0.2.53\"]\nkey = [\"xfr.example\"]\n";
    let plain = "forwarders = [\"tcp://[fe80::1%7]:5353\", \"tcp://[::1%8]:53\", \"9.9.9.9\"]\n\
        resolution = \"forward\"\n";
    let node = "name = \"dns1\"\nlisten = [\"192.168.1.2:53\", \"[fe80::1%2]:53\"]\n\
        allow_recursion = [\"10.0.0.0/8\", \"!10.1.0.0/16\"]\nhttp_path = \"/hidden\"\n\
        outbound_proxy = \"socks5://127.0.0.1:9050\"\noutbound_proxy_user = \"dns\"\n";
    let blocking = "mode = \"address\"\nblock_v4 = \"192.0.2.1\"\nbypass = [\"192.168.1.0/24\"]\n\n\
        [[source]]\nid = \"ads\"\nurl = \"https://lists.example/ads?token=(127.0.0.1)\"\n\n\
        [[block]]\nname = \"ads.example\"\nnote = \"the banner\"\n\n[[regex]]\npattern = \"^ads\"\n";
    let zone = "name = \"home.arpa\"\nserial = \"date\"\nnotify = [\"192.0.2.53\"]\n\n\
        [[update.allow]]\nkey = [\"ddns.example\"]\nnames = [\"*.home.arpa\"]\n\
        types = [\"A\", \"TYPE65000\"]\n\n[update.aging]\nrefresh_interval = \"36h\"\n";
    let consumer = CATALOG_PROFILES.replacen("lab.home.arpa", ".", 1);
    vec![
        ("node-empty", 0, String::new(), true),
        ("node-every", 0, text(node), true),
        ("node-unknown-key", 0, text("sentinel_key = 1\n"), false),
        ("node-refused", 0, text("listen = [\"sentinel\"]\n"), false),
        ("server-empty", 1, String::new(), true),
        ("server-every", 1, text(server), true),
        ("server-plain", 1, text(plain), true),
        ("server-unparsable", 1, text("resolution = \n"), false),
        (
            "server-wrong-type",
            1,
            text("[zones]\nretry = \"x\"\n"),
            false,
        ),
        ("blocking-empty", 2, String::new(), true),
        ("blocking-every", 2, text(blocking), true),
        (
            "blocking-refused",
            2,
            text("[[source]]\nid = \"a\"\nurl = \"http://a.example/\"\n"),
            false,
        ),
        ("clients-empty", 3, String::new(), true),
        ("clients-every", 3, text(CLIENTS), true),
        (
            "clients-refused-group",
            3,
            text("[[group]]\nname = \"sentinel\"\nsources = \"some\"\n"),
            false,
        ),
        ("zone-primary", 4, text(zone), true),
        ("zone-consumer", 4, consumer, true),
        ("zone-empty", 4, String::new(), false),
        (
            "node-console-url",
            0,
            text("console_url = \"https://dns.example:8443\"\n"),
            true,
        ),
        ("sign-in-empty", 5, String::new(), true),
        ("sign-in-every", 5, text(SIGN_IN), true),
        (
            "sign-in-refused",
            5,
            text("[oidc]\nissuer = \"http://login.example\"\nclient_id = \"a\"\n"),
            false,
        ),
    ]
}

/// The seeds of `debug_bundle_config`: written where `TADORU_WRITE_FUZZ_SEEDS` is set, and else held
/// to the files, which the target reads alike.
#[test]
fn bundle_seeds_are_written_and_hold() {
    let dir = target_dir("seeds", "debug_bundle_config");
    for (name, file, text, shows) in bundle_seeds() {
        let mut data = vec![file];
        data.extend_from_slice(text.as_bytes());
        let (file, read) = debug_bundle_config::decode(&data).expect("a seed is an input");
        assert_eq!(read, text, "{name}");
        let refused = settings::check_file(std::path::Path::new(file), read).err();
        let shown = debug_bundle_config::check(file, read);
        assert_eq!(shown, shows, "{name}: {refused:?}");
        let path = dir.join(name);
        if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
            std::fs::create_dir_all(&dir).expect("the seed directory");
            std::fs::write(&path, &data).expect("a seed written");
        }
        assert_eq!(
            std::fs::read(&path).ok(),
            Some(data),
            "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p settings seeds"
        );
    }
}

/// Every file under `regressions/debug_bundle_config/` holds the rules of the target. The target has
/// found no crash, so the directory holds no input, and this says so rather than passing on
/// nothing.
#[test]
fn every_bundle_regression_holds() {
    let dir = target_dir("regressions", "debug_bundle_config");
    assert!(
        inputs(&dir).is_empty(),
        "flip this assertion with the first crash file"
    );
    for (name, bytes) in inputs(&dir) {
        if let Some((file, text)) = debug_bundle_config::decode(&bytes) {
            eprintln!("replaying {name}");
            let _ = debug_bundle_config::check(file, text);
        }
    }
}
