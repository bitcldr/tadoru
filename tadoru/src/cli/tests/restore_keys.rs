//! The key files of the signed zones through `tadoru backup` and `tadoru restore`: the slot of each
//! zone, the word of its hold, a stop at each step with the same and with another archive, and the
//! loss of the facts of the signing.

use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

use state::HoldWord;

use super::saved::Saved;
use super::*;
use crate::cli::archive::{Kept, backup_reporting};
use crate::cli::restore::{RESTORE_STOPS_AT, restore_reporting, restore_taking_over};

const KEYS: &str = "secrets/dnssec/home-arpa/keys.toml";
const APEX: &[u8] = b"\x04home\x04arpa\x00";

/// A node that serves `home.arpa`, with a passphrase for its archives.
pub(super) struct Node {
    dir: tempfile::TempDir,
    pub(super) roots: Roots,
    pub(super) passphrase: PathBuf,
}

/// A new key file of `home.arpa`, and its identity.
type Key = (Vec<u8>, [u8; 32]);

fn new_key() -> Key {
    let apex = dns_proto::Name::from_text("home.arpa").unwrap();
    config::key_file_for_tests(&apex)
}

/// Put `octets` at the slot of `home.arpa`, as the server does: owner-only.
fn put_key(roots: &Roots, octets: &[u8]) {
    let path = roots.state.path.join(KEYS);
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path.parent().unwrap()).unwrap();
    std::fs::write(&path, octets).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn key_at(roots: &Roots) -> Option<Vec<u8>> {
    std::fs::read(roots.state.path.join(KEYS)).ok()
}

/// Write that the node served `home.arpa` signed, last with the key file of the identity `key`
/// where one is given.
fn served_signed(roots: &Roots, key: Option<&[u8; 32]>) {
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute(
            "INSERT OR REPLACE INTO served_signed (apex, name, since, key)
             VALUES (?1, 'home.arpa', 100, ?2)",
            rusqlite::params![APEX, key.map(<[u8; 32]>::as_slice)],
        )
        .unwrap();
}

impl Node {
    fn new() -> Self {
        let (dir, roots) = adopted_with_zone(ZONE);
        super::witness_commands::a_start(&roots);
        let passphrase = dir.path().join("passphrase");
        std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
        Self {
            dir,
            roots,
            passphrase,
        }
    }

    /// A node with a key that signed the zone, and its key.
    pub(super) fn signed() -> (Self, Vec<u8>) {
        let node = Self::new();
        let (key, identity) = new_key();
        put_key(&node.roots, &key);
        served_signed(&node.roots, Some(&identity));
        (node, key)
    }

    pub(super) fn archive(&self, name: &str) -> PathBuf {
        let archive = self.dir.path().join(name);
        let (kept, said) = self.backed(&archive);
        assert_eq!(kept, Kept::Whole, "{said}");
        archive
    }

    fn backed(&self, archive: &Path) -> (Kept, String) {
        let mut report = Vec::new();
        let kept = backup_reporting(
            &self.roots,
            Some(archive.to_path_buf()),
            false,
            Some(&self.passphrase),
            "0.1.0",
            &mut report,
        )
        .unwrap();
        (kept, String::from_utf8(report).unwrap())
    }

    fn restore(&self, archive: &Path, sealed: bool, yes: bool) -> Result<String, String> {
        restored_at(
            &self.roots,
            archive,
            (!sealed).then_some(&self.passphrase),
            yes,
        )
    }

    /// A run with `--yes` that stops at `step`, as a crash there.
    fn stopped_at(&self, archive: &Path, step: &'static str) {
        RESTORE_STOPS_AT.with(|at| at.set(Some(step)));
        let stopped = self.restore(archive, false, true);
        RESTORE_STOPS_AT.with(|at| at.set(None));
        let stopped = stopped.unwrap_err();
        assert!(stopped.contains("a test stopped"), "{stopped}");
        assert!(state::backup::unfinished(&self.roots.state.path));
    }

    fn taken_over(&self, archive: &Path, yes: bool) -> Result<String, String> {
        let mut report = Vec::new();
        let passphrase = Some(self.passphrase.as_path());
        restore_taking_over(&self.roots, archive, passphrase, yes, &mut report)?;
        Ok(String::from_utf8(report).unwrap())
    }
}

fn restored_at(
    roots: &Roots,
    archive: &Path,
    passphrase: Option<&PathBuf>,
    yes: bool,
) -> Result<String, String> {
    let mut report = Vec::new();
    let passphrase = passphrase.map(PathBuf::as_path);
    restore_reporting(roots, archive, passphrase, yes, "0.1.0", &mut report)?;
    Ok(String::from_utf8(report).unwrap())
}

/// The facts of the signing in the state root of `roots`.
fn signing(roots: &Roots) -> state::SigningRows {
    let rows = crate::cli::restore_witness::rows_at(&roots.state.path).unwrap();
    *rows.unwrap().0.signing
}

/// The word of the hold of `home.arpa`, after a restore that ended.
fn word(roots: &Roots) -> Option<HoldWord> {
    assert!(!state::backup::unfinished(&roots.state.path));
    let rows = signing(roots);
    let mut holds = rows.holds.iter();
    holds.find(|hold| hold.apex == APEX).map(|hold| hold.word)
}

/// A key of the archive goes into an empty slot. It is of this node where the node signed with it
/// last, and of an archive everywhere else. A key at the slot stays, whatever the archive carries.
/// The preview names what the run does, and no octet of a key is in it. Breaks: put a key over
/// another one, and call each key that reads one of this node.
#[test]
fn a_key_of_an_archive_goes_into_an_empty_slot_alone() {
    let (node, key) = Node::signed();
    let archive = node.archive("a.tar.gz");
    let path = node.roots.state.path.join(KEYS);

    std::fs::remove_file(&path).unwrap();
    let said = node.restore(&archive, false, false).unwrap();
    let comes = format!("{} comes from the archive", path.display());
    assert!(said.contains(&comes), "{said}");
    assert_eq!(key_at(&node.roots), None);
    let run = node.restore(&archive, false, true).unwrap();
    assert!(run.contains(&comes), "{run}");
    assert_eq!(key_at(&node.roots).as_ref(), Some(&key));
    assert_eq!(word(&node.roots), Some(HoldWord::Node));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // Another key, which signed last, and then one that did not.
    for (signed, wanted) in [(true, HoldWord::Node), (false, HoldWord::Archive)] {
        let (node, _) = Node::signed();
        let archive = node.archive("b.tar.gz");
        let (other, identity) = new_key();
        put_key(&node.roots, &other);
        served_signed(&node.roots, signed.then_some(&identity));
        let said = node.restore(&archive, false, true).unwrap();
        assert!(said.contains("keys.toml.aside`"), "{said}");
        let text = String::from_utf8(other.clone()).unwrap();
        let private = text
            .lines()
            .find(|line| line.starts_with("private"))
            .unwrap();
        assert!(!said.contains(private));
        assert_eq!(key_at(&node.roots), Some(other));
        assert_eq!(word(&node.roots), Some(wanted));
    }
}

/// A restore on a new machine: with the passphrase the key comes and is of an archive, and without
/// it no key comes. The lines say the way out of each hold: a raise of the fenced row, and a run
/// again with the passphrase. Break: one text for both.
#[test]
fn a_new_machine_gets_the_key_and_a_hold() {
    let (node, key) = Node::signed();
    let archive = node.archive("a.tar.gz");
    for sealed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let roots = super::restore_witness::empty_roots(dir.path());
        let passphrase = (!sealed).then_some(&node.passphrase);
        let preview = restored_at(&roots, &archive, passphrase, false).unwrap();
        // What a preview that was killed left goes with the next run, with the opened key in it.
        let left = roots.state.path.join(".restore-stage-0123456789abcdef");
        std::fs::create_dir_all(left.join("state/secrets/dnssec/home-arpa")).unwrap();
        std::fs::write(left.join("state").join(KEYS), &key).unwrap();
        restored_at(&roots, &archive, passphrase, true).unwrap();
        assert!(!left.exists());
        let (at, wanted, steps) = match sealed {
            false => (
                Some(key.clone()),
                HoldWord::Archive,
                "witness raise home.arpa",
            ),
            true => (None, HoldWord::None, "run this restore again"),
        };
        assert_eq!(key_at(&roots), at);
        assert_eq!(word(&roots), Some(wanted));
        assert!(preview.contains(steps), "{preview}");
        assert_eq!(preview.contains("--serve"), !sealed, "{preview}");
        assert_eq!(preview.contains("start the server"), !sealed, "{preview}");
    }
}

/// A key file that nothing can judge refuses the preview and the run, before the mark. Break: take
/// a refused file for an empty slot.
#[test]
fn a_key_file_with_a_wrong_mode_refuses_before_the_mark() {
    let (node, key) = Node::signed();
    let archive = node.archive("a.tar.gz");
    let path = node.roots.state.path.join(KEYS);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    for yes in [false, true] {
        let refused = node.restore(&archive, false, yes).unwrap_err();
        assert!(refused.contains("cannot be judged"), "{refused}");
        assert!(refused.contains("Nothing was replaced"), "{refused}");
        assert!(!state::backup::unfinished(&node.roots.state.path));
        assert_eq!(key_at(&node.roots).as_ref(), Some(&key));
    }
}

/// An older archive does not take the place of a newer key that stands prepared beside an empty slot:
/// the preview and the run refuse before the mark, and the file stays. Once a person moved it, the
/// restore works. The move goes to a name that no file has, because an older copy can be at the
/// first one. Or the file gets the name of the key file in place, and the restore keeps it. Breaks:
/// delete the prepared file for each key that comes; a name that is taken.
#[test]
fn a_newer_prepared_key_refuses_before_the_mark() {
    let (node, key) = Node::signed();
    let archive = node.archive("a.tar.gz");
    let path = node.roots.state.path.join(KEYS);
    let next = path.with_extension("toml.next");
    let (newer, _) = new_key();
    put_key(&node.roots, &newer);
    std::fs::rename(&path, &next).unwrap();
    let taken = next.with_extension("next.aside");
    std::fs::write(&taken, "an older copy").unwrap();
    let kept = next.with_extension("next.aside-2");
    let steps = format!(
        "stop the server, run `mv -n -- {0} {1}`, and restore again. If the parent of the zone \
         names this key, run `mv -n -- {0} {2}` instead, and the restore keeps it",
        next.display(),
        kept.display(),
        path.display()
    );
    for yes in [false, true] {
        let refused = node.restore(&archive, false, yes).unwrap_err();
        assert!(refused.contains(&steps), "{refused}");
        assert!(!state::backup::unfinished(&node.roots.state.path));
        assert_eq!(std::fs::read(&next).unwrap(), newer);
        assert_eq!(key_at(&node.roots), None);
    }
    std::fs::rename(&next, &kept).unwrap();
    node.restore(&archive, false, true).unwrap();
    assert_eq!(key_at(&node.roots), Some(key));
    assert_eq!(std::fs::read(&kept).unwrap(), newer);
    assert_eq!(std::fs::read(&taken).unwrap(), b"an older copy");

    let (node, _) = Node::signed();
    let archive = node.archive("a.tar.gz");
    let path = node.roots.state.path.join(KEYS);
    put_key(&node.roots, &newer);
    std::fs::rename(&path, path.with_extension("toml.next")).unwrap();
    node.restore(&archive, false, true).unwrap_err();
    std::fs::rename(path.with_extension("toml.next"), &path).unwrap();
    node.restore(&archive, false, true).unwrap();
    assert_eq!(key_at(&node.roots), Some(newer));
}

/// A stop between the create of the prepared file and the change of its mode leaves an empty file,
/// with the mode of the umask. The same archive goes on over it. One octet in it, and the restore
/// refuses. Break: the mode of an empty file refuses the archive that made it.
#[test]
fn a_stop_right_after_the_create_of_a_key_file_does_not_block_its_archive() {
    let (source, key) = Node::signed();
    let archive = source.archive("a.tar.gz");
    for (octets, mode, goes) in [("", 0o400, true), ("", 0o000, true), ("v", 0o400, false)] {
        let mut node = Node::new();
        node.passphrase.clone_from(&source.passphrase);
        node.stopped_at(&archive, "before a key file is placed");
        let next = node.roots.state.path.join(KEYS).with_extension("toml.next");
        std::fs::write(&next, octets).unwrap();
        std::fs::set_permissions(&next, std::fs::Permissions::from_mode(mode)).unwrap();
        let run = node.restore(&archive, false, true);
        assert_eq!(run.is_ok(), goes, "{octets:?} {mode:o}: {run:?}");
        assert_eq!(key_at(&node.roots), goes.then(|| key.clone()));
        assert_eq!(next.exists(), !goes, "{octets:?} {mode:o}");
    }
}

const STEPS: [&str; 4] = [
    "before a key file is prepared",
    "before a key file is placed",
    "before the files",
    "before the publication",
];

/// A stop at each step, then the same archive again: the key is there and held as one of an
/// archive, also where the first run placed it. Break: call a key that the run before placed one of
/// this node.
#[test]
fn the_same_archive_ends_the_same_after_a_stop_at_each_step() {
    let (source, key) = Node::signed();
    let archive = source.archive("a.tar.gz");
    for step in STEPS {
        let mut node = Node::new();
        node.passphrase.clone_from(&source.passphrase);
        node.stopped_at(&archive, step);
        node.restore(&archive, false, true)
            .unwrap_or_else(|error| panic!("{step}: {error}"));
        assert_eq!(key_at(&node.roots).as_ref(), Some(&key), "{step}");
        assert_eq!(word(&node.roots), Some(HoldWord::Archive), "{step}");
        let next = node.roots.state.path.join(KEYS).with_extension("toml.next");
        assert!(!next.exists(), "{step}");
    }
}

/// A stop after the archive A placed its key, then the archive B of a node that never signed the
/// zone: the key of A stays, and the zone is held though no witness names it, also where the run of
/// B stopped once more. The preview says that the file is not known to be of this node. Before A
/// placed its key, B leaves no hold. Break: hold only the zones of the witnesses.
#[test]
fn another_archive_holds_the_zone_of_a_key_that_an_unfinished_restore_placed() {
    let (source, key) = Node::signed();
    let first = source.archive("a.tar.gz");
    let mut plain = Node::new();
    plain.passphrase.clone_from(&source.passphrase);
    let second = plain.archive("b.tar.gz");
    for (step, placed) in [(STEPS[1], false), (STEPS[2], true), (STEPS[3], true)] {
        for twice in [false, true] {
            let mut node = Node::new();
            node.passphrase.clone_from(&source.passphrase);
            node.stopped_at(&first, step);
            let preview = node.taken_over(&second, false).unwrap();
            let named = preview.contains("not known to be of this node");
            assert_eq!(named, placed, "{step}: {preview}");
            if twice {
                RESTORE_STOPS_AT.with(|at| at.set(Some("before the publication")));
                let stopped = node.taken_over(&second, true);
                RESTORE_STOPS_AT.with(|at| at.set(None));
                stopped.unwrap_err();
                node.restore(&second, false, true).unwrap();
            } else {
                node.taken_over(&second, true).unwrap();
            }
            let expected = placed.then_some(HoldWord::Archive);
            assert_eq!(word(&node.roots), expected, "{step} {twice}");
            assert_eq!(
                key_at(&node.roots),
                placed.then(|| key.clone()),
                "{step} {twice}"
            );
        }
    }
}

/// The archive B has the same key as the archive A, from before the first signed version of the zone,
/// so its witness does not name the zone. After A stopped with the key in place, B holds the zone,
/// also where the run of B stopped once more. Break: take the same key in the archive for a proof.
#[test]
fn another_archive_with_the_same_key_holds_its_zone_too() {
    let (source, key) = Node::signed();
    let first = source.archive("a.tar.gz");
    let mut before = Node::new();
    before.passphrase.clone_from(&source.passphrase);
    put_key(&before.roots, &key);
    let second = before.archive("b.tar.gz");
    for twice in [false, true] {
        let mut node = Node::new();
        node.passphrase.clone_from(&source.passphrase);
        node.stopped_at(&first, STEPS[2]);
        if twice {
            RESTORE_STOPS_AT.with(|at| at.set(Some(STEPS[3])));
            let stopped = node.taken_over(&second, true);
            RESTORE_STOPS_AT.with(|at| at.set(None));
            stopped.unwrap_err();
            node.restore(&second, false, true).unwrap();
        } else {
            node.taken_over(&second, true).unwrap();
        }
        assert_eq!(word(&node.roots), Some(HoldWord::Archive), "{twice}");
        assert_eq!(key_at(&node.roots).as_ref(), Some(&key), "{twice}");
    }
}

const POLICY: &str = "[signing]\nenabled = true\n";

/// A zone with a policy, with no row and no key, comes back beside a plain zone from an archive that
/// marks the history lost. The lines of the merge say that `accept` takes the plain one alone. A start
/// after the loss holds the zone, and an archive from before that start has no hold, so there the
/// policy alone says it. The control: with no policy, no zone is held and the lines do not say it.
/// Break: the sentence for a held zone alone.
#[test]
fn the_merge_names_accept_for_no_zone_with_a_policy_alone() {
    let _open = settings::open_signing_for_tests();
    for (policy, started) in [("", true), (POLICY, true), (POLICY, false)] {
        let (dir, roots) = adopted_with_zones(&[("home.arpa", policy), ("lab.arpa", "")], ZONE);
        let passphrase = dir.path().join("passphrase");
        std::fs::write(&passphrase, "a long enough passphrase\n").unwrap();
        super::witness_commands::a_start(&roots);
        state::testing::witness_dropped(&roots.state.path).unwrap();
        if started {
            super::witness_commands::a_start(&roots);
        }
        let source = Node {
            dir,
            roots,
            passphrase,
        };
        let archive = source.dir.path().join("a.tar.gz");
        let _ = source.backed(&archive);
        let dir = tempfile::tempdir().unwrap();
        let roots = super::restore_witness::empty_roots(dir.path());
        let said = restored_at(&roots, &archive, Some(&source.passphrase), true).unwrap();
        assert!(
            said.contains("stops until `tadoru zone witness accept`"),
            "{said}"
        );
        let signed = !policy.is_empty();
        assert_eq!(said.contains("is held"), signed && started, "{said}");
        assert_eq!(word(&roots).is_some(), signed && started, "{said}");
        let accept = "`tadoru zone witness accept` writes no row of a signed zone";
        assert_eq!(said.contains(accept), signed, "{said}");
    }
}

/// An archive of a node with a damaged witness takes over a new machine where a key was placed: the
/// zone is held and has no row under the mark of a lost history, so its steps raise first. Break:
/// name a raise for a fenced row alone.
#[test]
fn a_zone_with_no_row_after_a_loss_is_raised_first() {
    let (source, _) = Node::signed();
    let first = source.archive("a.tar.gz");
    without_a_witness(&source.roots);
    let second = source.dir.path().join("b.tar.gz");
    assert_eq!(source.backed(&second).0, Kept::NoSigningKeys);
    let dir = tempfile::tempdir().unwrap();
    let node = Node {
        roots: super::restore_witness::empty_roots(dir.path()),
        dir,
        passphrase: source.passphrase.clone(),
    };
    node.stopped_at(&first, STEPS[2]);
    let preview = node.taken_over(&second, false).unwrap();
    let raise = "to serve the zone signed again, with the server stopped, run `tadoru zone witness \
                 raise home.arpa. <serial>`. Ask each secondary for its SOA. After a raise the zone \
                 serves the serial one past the one that you give";
    assert!(preview.contains(raise), "{preview}");
    let next = "Then start the server. Then run `tadoru zone signing override home.arpa. --serve`";
    assert!(preview.contains(next), "{preview}");
    let accept = "`tadoru zone witness accept` writes no row of a signed zone";
    assert!(preview.contains(accept), "{preview}");
    let said = node.taken_over(&second, true).unwrap();
    assert!(said.contains(accept), "{said}");
    assert_eq!(word(&node.roots), Some(HoldWord::Archive));
    assert!(signing(&node.roots).lost.is_some());
}

/// The arguments that a shell gives to the program of `line`, the program first.
fn arguments(line: &str) -> Vec<String> {
    let script = format!("printf '%s\\0' {line}");
    let ran = std::process::Command::new("sh")
        .args(["-c", &script])
        .output()
        .unwrap();
    assert!(ran.status.success() && ran.stderr.is_empty(), "{line}");
    let text = String::from_utf8(ran.stdout).unwrap();
    text.split_terminator('\0').map(String::from).collect()
}

/// Read the text of `command` with a shell and with the command line of this build, and hold what
/// they make of it against what the command means. The arms have no other: a new command needs its
/// row here.
fn runs_as_it_says(command: &config::PrintedCommand<'_>) {
    use config::PrintedCommand as Printed;

    use crate::cli::zone_command::zone_signing::ZoneSigningCommand;
    use crate::cli::zone_command::{ZoneCommand, ZoneJournalCommand, ZoneWitnessCommand};

    let text = command.to_string();
    let words = arguments(
        &[
            ("<serial>", "8"),
            ("<seconds>", "9"),
            ("<zone>", "home-1"),
            ("<file>", "key.pem"),
        ]
        .iter()
        .fold(text.clone(), |text, (place, value)| {
            text.replace(place, value)
        }),
    );
    let zone_command = || {
        let read = <crate::Args as clap::Parser>::try_parse_from(&words);
        match read.map(|args| args.command) {
            Ok(Some(crate::Command::Zone { what })) => what,
            read => panic!("{text}: {read:?}"),
        }
    };
    let same = |read: &str, apex: &str| {
        let name = |text| dns_proto::Name::from_text(text).unwrap();
        assert_eq!(name(read), name(apex), "{text}");
    };
    let overrides = |apex: &str, means: state::OverrideWay| match zone_command() {
        ZoneCommand::Signing {
            what:
                ZoneSigningCommand::Override {
                    apex: read,
                    way,
                    confirm: None,
                },
        } => {
            same(&read, apex);
            assert_eq!(way.of(), means, "{text}");
        }
        read => panic!("{text}: {read:?}"),
    };
    match command {
        Printed::Raise {
            apex,
            serial,
            max_expire,
        } => match zone_command() {
            ZoneCommand::Witness {
                what:
                    ZoneWitnessCommand::Raise {
                        apex: read,
                        serial: to,
                        max_expire: expire,
                        old_serials: None,
                    },
            } => {
                same(&read, apex);
                assert_eq!(to, serial.map_or(8, dns_proto::Serial::value), "{text}");
                assert_eq!(expire, max_expire.then_some(9), "{text}");
            }
            read => panic!("{text}: {read:?}"),
        },
        Printed::Reset { apex } => match zone_command() {
            ZoneCommand::Witness {
                what: ZoneWitnessCommand::Reset { apex: read },
            } => same(&read, apex),
            read => panic!("{text}: {read:?}"),
        },
        Printed::Thaw { zone, bump } => match zone_command() {
            ZoneCommand::Thaw {
                zone: read,
                serial_bump,
            } => {
                assert_eq!(zone::ZoneId::new(&read).as_ref(), Ok(*zone), "{text}");
                assert_eq!(serial_bump, *bump, "{text}");
            }
            read => panic!("{text}: {read:?}"),
        },
        Printed::Remake { zone } => match zone_command() {
            ZoneCommand::Journal {
                what: ZoneJournalCommand::Remake { zone: read },
            } => assert_eq!(zone::ZoneId::new(&read).as_ref(), Ok(*zone), "{text}"),
            read => panic!("{text}: {read:?}"),
        },
        Printed::Import => match zone_command() {
            ZoneCommand::Signing {
                what:
                    ZoneSigningCommand::Import {
                        zone,
                        key_file,
                        algorithm: None,
                    },
            } => {
                assert_eq!(zone, "home-1", "{text}");
                assert_eq!(key_file, std::path::Path::new("key.pem"), "{text}");
            }
            read => panic!("{text}: {read:?}"),
        },
        Printed::NewKey => match zone_command() {
            ZoneCommand::Signing {
                what: ZoneSigningCommand::On { zone, settings },
            } => {
                assert_eq!(zone, "home-1", "{text}");
                assert!(settings.is_new_key_alone(), "{text}");
            }
            read => panic!("{text}: {read:?}"),
        },
        Printed::Serve { apex } => overrides(apex, state::OverrideWay::Serve),
        Printed::Leave { apex } => overrides(apex, state::OverrideWay::Leave),
        Printed::Move { from, to } => assert_eq!(words, ["mv", "-n", "--", from, to]),
    }
}

/// Every command that the steps of a hold can print, for names that a shell or the command line
/// reads in another way as they are. The shell and the parser give back what the step means, and no
/// step prints a command that this does not know. A label with a dot in it, where the shell takes the
/// backslash, is another zone. Breaks: an argument with no quotes, a name with a dash in front as it
/// is, the apex for the id, and a new command with no row.
#[test]
fn each_printed_command_does_what_its_step_says() {
    use config::{Archived, HeldRow, HeldSlot, HeldZone, PrintedCommand as Printed};

    let labels: [&[u8]; 8] = [
        b"home", b"a.b", b"-x", b"it's", b"a b$c`d", b"*", b"\xff\n", b"a\\b;#",
    ];
    let mut printed = std::collections::BTreeSet::new();
    for (label, id) in labels.into_iter().zip(["home-1", "-x"].iter().cycle()) {
        let mut wire = vec![u8::try_from(label.len()).unwrap()];
        wire.extend_from_slice(label);
        wire.extend_from_slice(b"\x04arpa\x00");
        let apex = dns_proto::Name::parse(&wire, 0).unwrap().0.to_string();
        let id = zone::ZoneId::new(id).unwrap();
        let from = format!("/s p/it's $HOME/{}/keys.toml", id.as_str());
        let to = format!("{from}.aside");
        let apex = apex.as_str();
        let mut known = vec![
            Printed::Reset { apex },
            Printed::Import,
            Printed::NewKey,
            Printed::Serve { apex },
            Printed::Leave { apex },
            Printed::Move {
                from: &from,
                to: &to,
            },
        ];
        known.extend([false, true].map(|bump| Printed::Thaw { zone: &id, bump }));
        known.push(Printed::Remake { zone: &id });
        let (lowest, highest) = (dns_proto::Serial::new(8), dns_proto::Serial::new(1 << 30));
        for serial in [None, Some(lowest), Some(dns_proto::Serial::new(10_007))] {
            known.extend([false, true].map(|max_expire| Printed::Raise {
                apex,
                serial,
                max_expire,
            }));
        }
        known.iter().for_each(runs_as_it_says);
        let known: Vec<String> = known.iter().map(ToString::to_string).collect();

        let archives = [Archived::No, Archived::Yes, Archived::ByLaterBuild];
        let mut slots = vec![HeldSlot::Reads];
        for archived in archives {
            slots.push(HeldSlot::Empty { archived });
            slots.push(HeldSlot::Blocked {
                path: PathBuf::from(&from),
                aside: PathBuf::from(&to),
                archived,
            });
        }
        let mut zones = vec![HeldZone::Gone, HeldZone::There];
        zones.extend([false, true].map(|bump| HeldZone::Frozen {
            zone: id.clone(),
            bump,
        }));
        zones.push(HeldZone::Damaged {
            zone: id.clone(),
            journal: PathBuf::from(&from),
            aside: PathBuf::from(&to),
        });
        let rows = [
            HeldRow::Serves,
            HeldRow::Fenced { lowest, highest },
            HeldRow::Fenced {
                lowest,
                highest: lowest,
            },
            HeldRow::Missing {
                wrote: [None, Some(highest)],
            },
            HeldRow::Ended,
        ]
        .into_iter()
        .flat_map(|row| [(row, false), (row, true)]);
        for zone in &zones {
            for slot in &slots {
                for row in rows.clone() {
                    let mut steps = config::hold_steps(apex, zone, slot, row);
                    // A name can hold the mark that stands around a command, so each known command
                    // goes out of the text first.
                    for command in &known {
                        let marked = format!("`{command}`");
                        if steps.contains(&marked) {
                            printed.insert(command.clone());
                            steps = steps.replace(&marked, "");
                        }
                    }
                    let rest = steps
                        .replacen(apex, "", 1)
                        .replace("As <seconds>, give", "");
                    assert!(!rest.contains(['`', '\'', '<']), "{rest}");
                    assert!(!rest.contains("tadoru "), "{rest}");
                }
            }
        }
        for command in &known {
            assert!(printed.contains(command), "{command} is in no step");
        }
    }
}

/// A run that finishes a publication looks at the slots again. Where the key is still there, it
/// ends on the published state file, and says what stands at the slot and the way out of the hold.
/// Where the key went, it builds again and brings the key. The preview over the marker says that it
/// does not tell which keys are placed. Breaks: end on what was published with no look, and end
/// with no word of the hold.
#[test]
fn a_finished_publication_that_no_longer_fits_is_built_again() {
    let (source, key) = Node::signed();
    let archive = source.archive("a.tar.gz");
    let mut marked = 0;
    // Each run starts from the same node, which one make gives.
    let mut node = Node::new();
    node.passphrase.clone_from(&source.passphrase);
    let saved = Saved::of(node.dir.path());
    let root = &node.roots.state.path;
    for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
        for gone in [false, true] {
            saved.put_back();
            state::publish::stop_after_act(act);
            let stopped = node.restore(&archive, false, true);
            if stopped.is_ok() || !root.join(state::publish::MARKER).exists() {
                continue;
            }
            marked += 1;
            let preview = node.restore(&archive, false, false).unwrap();
            let says = "does not say which key files of signed zones are placed";
            assert!(preview.contains(says), "{act}: {preview}");
            if gone {
                std::fs::remove_file(root.join(KEYS)).unwrap();
            }
            let said = node.restore(&archive, false, true).unwrap();
            let built = said.contains("keys.toml comes from the archive");
            assert_eq!(built, gone, "{act}: {said}");
            let stays = said.contains("keys.toml stays: it holds signing keys");
            assert_eq!(stays, !gone, "{act}: {said}");
            // A run that builds prints its steps on the standard output alone.
            assert_eq!(said.contains("--serve`"), !gone, "{act}: {said}");
            assert_eq!(key_at(&node.roots).as_ref(), Some(&key), "{act} {gone}");
            assert_eq!(word(&node.roots), Some(HoldWord::Archive), "{act} {gone}");
        }
    }
    assert!(marked > 1);
}

/// The same with an archive that has no key, onto the node that signed with its own key. Where the
/// whole directory of the keys went since the stop, the published hold names a key that is not
/// there, so the run builds again. Break: end on what was published where no key is here or in the
/// archive.
#[test]
fn a_finished_publication_with_no_key_left_is_built_again() {
    let mut marked = 0;
    // Each run starts from the same node with its archive, which one make gives.
    let (node, _) = Node::signed();
    let root = &node.roots.state.path;
    let keys = root.join("secrets/dnssec");
    let aside = node.dir.path().join("aside");
    std::fs::rename(&keys, &aside).unwrap();
    let archive = node.archive("a.tar.gz");
    std::fs::rename(&aside, &keys).unwrap();
    let saved = Saved::of(node.dir.path());
    for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
        for gone in [false, true] {
            saved.put_back();
            state::publish::stop_after_act(act);
            let stopped = node.restore(&archive, false, true);
            if stopped.is_ok() || !root.join(state::publish::MARKER).exists() {
                continue;
            }
            marked += 1;
            if gone {
                std::fs::rename(&keys, &aside).unwrap();
            }
            let said = node.restore(&archive, false, true).unwrap();
            assert_eq!(said.contains("--serve`"), !gone, "{act}: {said}");
            let wanted = if gone { HoldWord::None } else { HoldWord::Node };
            assert_eq!(word(&node.roots), Some(wanted), "{act} {gone}");
        }
    }
    assert!(marked > 1);
}

/// Damage the serial witness of `roots`, as a file that lost a table.
fn without_a_witness(roots: &Roots) {
    rusqlite::Connection::open(roots.state.path.join(state::STATE_FILE))
        .unwrap()
        .execute_batch("DROP TABLE served_signed")
        .unwrap();
}

/// A node with no directory for keys never signed, so a damaged witness changes nothing of its
/// backup: it is whole for the command, and a restore of it marks no loss of the signing by the
/// archive. Break: take each damaged witness for a loss of keys.
#[test]
fn a_node_that_never_signed_backs_up_as_before_with_no_witness() {
    let node = Node::new();
    // A node with a secret, because the backup looks for the keys only then.
    let secrets = node.roots.state.path.join("secrets");
    std::fs::create_dir_all(&secrets).unwrap();
    std::fs::write(secrets.join("one"), "a secret").unwrap();
    assert!(!secrets.join("dnssec").exists());
    without_a_witness(&node.roots);
    let archive = node.dir.path().join("a.tar.gz");
    let (kept, said) = node.backed(&archive);
    assert_eq!(kept, Kept::Whole, "{said}");
    assert!(!said.contains("signing"), "{said}");
    assert!(!state::backup::manifest_of(&archive).unwrap().signing_lost());
}

/// A backup of a node with a key and a serial witness that does not read has no key in it, says so
/// with the way to repair it, and gives its own answer to the command. A restore of it on a new
/// machine writes that the facts of the signing are lost. Breaks: a plain success, and no word in
/// the archive.
#[test]
fn a_backup_with_no_witness_has_no_key_and_its_restore_marks_the_loss() {
    let (node, _) = Node::signed();
    without_a_witness(&node.roots);
    let archive = node.dir.path().join("a.tar.gz");
    let (kept, said) = node.backed(&archive);
    assert_eq!(kept, Kept::NoSigningKeys);
    assert!(
        said.contains("is written without the signing keys"),
        "{said}"
    );
    assert!(said.contains("run the backup again"), "{said}");
    let manifest = state::backup::manifest_of(&archive).unwrap();
    assert!(manifest.signing_lost());
    let mut entries = manifest.entries.iter();
    assert!(!entries.any(|entry| entry.path.starts_with("secrets/dnssec")));

    let dir = tempfile::tempdir().unwrap();
    let roots = super::restore_witness::empty_roots(dir.path());
    restored_at(&roots, &archive, Some(&node.passphrase), true).unwrap();
    assert!(signing(&roots).lost.is_some());
}

/// On the machine of that restore, `accept` runs before the first start. A key file that somebody
/// put there says that the zone was served signed, so `accept` leaves the zone out and writes no row.
/// The control: with no key file, it writes the row. Break: the command line hands no key files in.
#[test]
fn an_accept_before_the_first_start_reads_the_key_files() {
    use crate::cli::{witness, zone_command::ZoneWitnessCommand};
    let (node, key) = Node::signed();
    without_a_witness(&node.roots);
    let archive = node.dir.path().join("a.tar.gz");
    assert_eq!(node.backed(&archive).0, Kept::NoSigningKeys);
    for placed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let roots = super::restore_witness::empty_roots(dir.path());
        restored_at(&roots, &archive, Some(&node.passphrase), true).unwrap();
        if placed {
            put_key(&roots, &key);
        }
        let ran = witness::run(&roots, ZoneWitnessCommand::Accept { max_expire: None });
        assert_eq!(ran.is_err(), placed, "{ran:?}");
        let rows = crate::cli::restore_witness::rows_at(&roots.state.path).unwrap();
        let rows = rows.unwrap().0.rows;
        assert_eq!(rows.iter().any(|row| row.apex == APEX), !placed);
    }
}

/// A key that never signed: a whole run holds nothing, and one that a stop cut short holds the zone.
/// The steps then have the way back to unsigned too, because no signed version exists to serve.
/// Break: `--serve` alone beside a key that reads.
#[test]
fn a_zone_held_after_a_stop_alone_can_leave() {
    let source = Node::new();
    put_key(&source.roots, &new_key().0);
    let archive = source.archive("a.tar.gz");
    let node = || Node {
        passphrase: source.passphrase.clone(),
        ..Node::new()
    };
    let whole = node();
    let said = whole.restore(&archive, false, true).unwrap();
    assert!(!said.contains("signing override"), "{said}");
    assert_eq!(word(&whole.roots), None);
    let cut = node();
    cut.stopped_at(&archive, STEPS[2]);
    let preview = cut.restore(&archive, false, false).unwrap();
    let leave = "Or, to end its signing, start the server. Then run `tadoru zone signing override \
                 home.arpa. --leave`";
    assert!(preview.contains(leave), "{preview}");
    cut.restore(&archive, false, true).unwrap();
    assert_eq!(word(&cut.roots), Some(HoldWord::Archive));
}

/// The run above, stopped after its publication: a whole run held nothing, and the next one holds the
/// zone of the key that stands. So it builds again, and says so for the missing hold, because no key
/// file changed. Break: a line that names a change of the key files.
#[test]
fn a_publication_that_lacks_a_hold_is_built_again() {
    let source = Node::new();
    put_key(&source.roots, &new_key().0);
    let archive = source.archive("a.tar.gz");
    let mut marked = 0;
    // Each run starts from the same node, which one make gives.
    let node = Node {
        passphrase: source.passphrase.clone(),
        ..Node::new()
    };
    let saved = Saved::of(node.dir.path());
    for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
        saved.put_back();
        state::publish::stop_after_act(act);
        let stopped = node.restore(&archive, false, true);
        let marker = node.roots.state.path.join(state::publish::MARKER);
        if stopped.is_ok() || !marker.exists() {
            continue;
        }
        marked += 1;
        let key = key_at(&node.roots);
        assert!(key.is_some(), "{act}");
        let said = node.restore(&archive, false, true).unwrap();
        let line = "the state file that a stopped run published does not hold each zone that this \
                    run holds, or not with the key files as they are now, so this run builds again";
        assert_eq!(said.matches(line).count(), 1, "{act}: {said}");
        assert_eq!(key_at(&node.roots), key, "{act}");
        assert_eq!(word(&node.roots), Some(HoldWord::Archive), "{act}");
    }
    assert!(marked > 0);
}

/// A damaged frame after the freeze of a zone lets the restore go on, and the start then stops the
/// zone. After the restore no journal command and no thaw takes that journal, so the steps of a hold
/// move it away and make an empty one. The control: a node that signs nothing, where these commands
/// end the stop and the zone takes a freeze again. Break: the thaw of a whole journal.
#[test]
fn a_held_zone_with_a_damaged_frozen_journal_moves_it_away() {
    use crate::cli::zone_command as zone;
    let id = "home-arpa";
    for signed in [true, false] {
        let node = Node::new();
        let archive = node.archive("a.tar.gz");
        zone::freeze_zone(&node.roots, id).unwrap();
        let journal = node.roots.state.path.join("zones/home-arpa/updates.jnl");
        let mut bytes = std::fs::read(&journal).unwrap();
        bytes.extend_from_slice(&[0xff; 64]);
        std::fs::write(&journal, bytes).unwrap();
        // No command freezes a zone that is served signed yet.
        if signed {
            let (key, identity) = new_key();
            put_key(&node.roots, &key);
            served_signed(&node.roots, Some(&identity));
            let preview = node.restore(&archive, false, false).unwrap();
            let journal = journal.display();
            let repair = format!(
                "with the server stopped, move the damaged journal of the zone out of the way: run \
                 `mv -n -- {journal} {journal}.aside`. Then run `tadoru zone journal remake {id}`, \
                 which makes an empty journal for the files of the archive. Then start the server. Then run `tadoru zone signing override \
                 home.arpa."
            );
            assert_eq!(preview.matches(&repair).count(), 2, "{preview}");
            assert!(!preview.contains("tadoru zone thaw"), "{preview}");
            continue;
        }
        node.restore(&archive, false, true).unwrap();
        zone::cut_journal(&node.roots, id, None).unwrap_err();
        zone::thaw_zone(&node.roots, id, config::ThawSerial::AsWritten).unwrap_err();
        zone::remake_journal(&node.roots, id).unwrap_err();
        std::fs::rename(&journal, journal.with_extension("jnl.aside")).unwrap();
        zone::remake_journal(&node.roots, id).unwrap();
        super::witness_commands::a_start(&node.roots);
        zone::freeze_zone(&node.roots, id).unwrap();
    }
}

/// A fenced row with one serial left: a raise needs room for one more, so the steps name the reset,
/// in the preview and in the run that finishes a publication. Break: a raise by the bound alone.
#[test]
fn a_fenced_row_with_no_room_is_reset() {
    let (source, _) = Node::signed();
    let store = rusqlite::Connection::open(source.roots.state.path.join(state::STATE_FILE));
    let sql = "UPDATE witness SET first = 1, serial = ?1 WHERE apex = ?2";
    let last = (1_u32 << 31) - 1;
    let changed = store.unwrap().execute(sql, rusqlite::params![last, APEX]);
    assert_eq!(changed.unwrap(), 1);
    let archive = source.archive("a.tar.gz");
    let reset = "with the server stopped, run `tadoru zone witness reset home.arpa.`";
    for act in 0..state::publish::ACTS_OF_A_PUBLICATION {
        let dir = tempfile::tempdir().unwrap();
        let node = Node {
            roots: super::restore_witness::empty_roots(dir.path()),
            dir,
            passphrase: source.passphrase.clone(),
        };
        let preview = node.restore(&archive, false, false).unwrap();
        assert!(preview.contains(reset), "{preview}");
        state::publish::stop_after_act(act);
        let stopped = node.restore(&archive, false, true);
        let marker = node.roots.state.path.join(state::publish::MARKER);
        if stopped.is_ok() || !marker.exists() {
            continue;
        }
        let said = node.restore(&archive, false, true).unwrap();
        assert!(said.contains(reset), "{act}: {said}");
        return;
    }
    panic!("no stop left a marker");
}

/// Where no witness stands on either side, a key at a slot makes one with the mark of the loss. The
/// control: with no key, the restore makes no witness, as before.
#[test]
fn a_key_with_no_witness_anywhere_marks_the_loss() {
    // A node that never started: its ledger has no mark of a witness, which would tell of a loss.
    let (source, source_roots) = adopted_with_zone(ZONE);
    let archive = source.path().join("a.tar.gz");
    super::archive_with_no_witness(&source_roots, &archive);
    for with_key in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let roots = super::restore_witness::empty_roots(dir.path());
        std::fs::create_dir_all(&roots.state.path).unwrap();
        if with_key {
            put_key(&roots, &new_key().0);
        }
        let preview = restored_at(&roots, &archive, None, false).unwrap();
        let says = preview.contains("the facts of the signing will be marked as lost");
        assert_eq!(says, with_key, "{preview}");
        restored_at(&roots, &archive, None, true).unwrap();
        let rows = crate::cli::restore_witness::rows_at(&roots.state.path).unwrap();
        let lost = rows.map(|(rows, _)| rows.signing.lost.is_some());
        assert_eq!(lost, with_key.then_some(true));
    }
}

/// The report of a backup names the key file that it leaves out. Break: seal each file of the name.
#[test]
fn a_backup_names_a_key_file_that_does_not_read() {
    let (node, key) = Node::signed();
    put_key(&node.roots, &key[..key.len() / 2]);
    let archive = node.dir.path().join("a.tar.gz");
    let (kept, said) = node.backed(&archive);
    assert_eq!(kept, Kept::Whole);
    let named = format!(
        "does not carry the key file {}",
        node.roots.state.path.join(KEYS).display()
    );
    assert!(said.contains(&named), "{said}");
    assert!(!state::backup::manifest_of(&archive).unwrap().signing_lost());
}
