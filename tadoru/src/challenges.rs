//! The end of `tadoru restore` for the records of DNS-01 challenges.
//!
//! An archive holds `pki/acme/challenges.toml` with the rest of `pki/`, and the ledger, and no
//! journal. The two can disagree after a restore, because each is the copy of its own moment. So
//! the restore holds them to each other: a held add that no line names gets a line, and the task
//! removes its record or finds it gone. A line that no held add of the same record names cannot
//! prove a removal, so it goes, and its record is listed. So is each other TXT record at the owner
//! of a name of `acme_names` that no line names, such as one that a checkpoint wrote. Such a record
//! can be the operator's or another ACME client's, so the list says to check each one and deletes
//! none.

use std::collections::HashSet;
use std::io::Write;
use std::path::Path;

use acme::store::{ChallengeLine, Store};

/// What the end of a restore did with the records of DNS-01.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Reconciled {
    /// The lines given to held adds that no line named.
    pub added: Vec<ChallengeLine>,
    /// The lines dropped: no held add of the same record names them, or another line took it.
    pub dropped: Vec<ChallengeLine>,
    /// The held adds whose record the ledger does not keep in words, which get no line.
    pub wordless: Vec<String>,
    /// The TXT records that a challenge can have left, each once.
    pub candidates: Vec<Candidate>,
}

/// A TXT record that a challenge can have left in a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub zone: String,
    pub owner: String,
    /// The data of the record as a zone file writes it, with its quotes and escapes.
    pub text: String,
}

impl Candidate {
    /// What makes two candidates one record: the zone, the owner in lower case, and the data.
    fn key(&self) -> (String, String, String) {
        (self.zone.clone(), lowered(&self.owner), self.text.clone())
    }
}

/// Hold the lines of `challenges.toml` under `state_root` and the held adds of `control` to each
/// other, write the lines that stay, and list the candidates against `snapshot`, the restored
/// configuration. A line stays where a held add has its id and the same record, one line for each
/// add. A second run finds nothing more to do, so a restore that stops after this can run again.
pub(crate) fn reconcile(
    state_root: &Path,
    control: &state::ControlStore,
    snapshot: &settings::Unserved,
) -> Result<Reconciled, String> {
    let store = Store::new(state_root);
    let lines = store
        .challenges()
        .map_err(|error| format!("the lines of the DNS-01 challenges cannot be read: {error}"))?;
    let held = control
        .held_adds()
        .map_err(|error| format!("the held DNS-01 records cannot be read: {error}"))?;
    // Each held add with its record in words, and whether it is activated: only an activated add
    // proves a removal, so only its line hides its record from the candidates. The recovery of a
    // start can settle any other as failed, and its record then has no line that removes it.
    let mut unmatched: Vec<(&config::CommandId, &state::AcmeTxt, bool)> = Vec::new();
    let mut wordless = Vec::new();
    for add in &held {
        match &add.record {
            Some(record) => unmatched.push((
                &add.id,
                record,
                add.state == tadoru_core::CommandState::Activated,
            )),
            None => wordless.push(add.id.as_str().to_owned()),
        }
    }
    let (mut kept, mut dropped, mut proving) = (Vec::new(), Vec::new(), Vec::new());
    for line in lines {
        let matched = unmatched.iter().position(|(id, record, _)| {
            id.as_str() == line.add
                && record.zone == line.zone
                && lowered(&record.owner) == lowered(&line.owner)
                && record.value == line.value
        });
        match matched {
            Some(at) => {
                if unmatched.remove(at).2 {
                    proving.push(line.clone());
                }
                kept.push(line);
            }
            None => dropped.push(line),
        }
    }
    let mut added = Vec::new();
    for (id, record, activated) in unmatched {
        let line = ChallengeLine {
            name: None,
            zone: record.zone.clone(),
            owner: record.owner.clone(),
            value: record.value.clone(),
            placement: None,
            add: id.as_str().to_owned(),
            removal: None,
        };
        if activated {
            proving.push(line.clone());
        }
        added.push(line);
    }
    if !added.is_empty() || !dropped.is_empty() {
        let lines: Vec<ChallengeLine> = kept.iter().chain(&added).cloned().collect();
        store.write_challenges(&lines).map_err(|error| {
            format!("the lines of the DNS-01 challenges cannot be written: {error}")
        })?;
    }
    let lined: HashSet<(String, String, String)> = proving
        .iter()
        .map(|line| {
            (
                line.zone.clone(),
                lowered(&line.owner),
                text_of(&line.value),
            )
        })
        .collect();
    let mut candidates: Vec<Candidate> = dropped
        .iter()
        .map(|line| Candidate {
            zone: line.zone.clone(),
            owner: line.owner.clone(),
            text: text_of(&line.value),
        })
        .collect();
    candidates.extend(
        standing(snapshot)?
            .into_iter()
            .filter(|found| !lined.contains(&found.key())),
    );
    candidates.sort_by_key(Candidate::key);
    candidates.dedup_by_key(|candidate| candidate.key());
    Ok(Reconciled {
        added,
        dropped,
        wordless,
        candidates,
    })
}

/// Each TXT record at the owner of a name of `acme_names`, whatever the challenge: the place of
/// the record of a dns-01 challenge, as the preflight places it.
fn standing(snapshot: &settings::Unserved) -> Result<Vec<Candidate>, String> {
    let Some(acme) = snapshot.node.acme() else {
        return Ok(Vec::new());
    };
    let zones = snapshot
        .zones
        .clone()
        .check()
        .map_err(|error| format!("the restored zones cannot be read: {error}"))?;
    let mut found = Vec::new();
    for name in acme.names() {
        // A name that does not place is the business of the preflight of the next start.
        let Ok((zone, owner)) = settings::cross_file::dns01_place(
            &snapshot.server,
            &zones,
            name,
            settings::cross_file::Routes::NotAsked,
        ) else {
            continue;
        };
        if let zone::Found::Data(set) = zone.look_up(&owner, dns_proto::RecordType::TXT) {
            found.extend(set.iter().map(|record| Candidate {
                zone: zone.id().as_str().to_owned(),
                owner: owner.to_string(),
                text: record.rdata.to_string(),
            }));
        }
    }
    Ok(found)
}

/// The value of a line as a zone file writes TXT data of it, in strings of 255 octets at most.
fn text_of(value: &str) -> String {
    let mut data = Vec::with_capacity(value.len() + value.len() / 255 + 1);
    for chunk in value.as_bytes().chunks(255) {
        // A chunk holds 255 octets at most, so its length fits.
        data.push(u8::try_from(chunk.len()).unwrap_or(u8::MAX));
        data.extend_from_slice(chunk);
    }
    if value.is_empty() {
        data.push(0);
    }
    match dns_proto::TxtData::new(&data) {
        Some(text) => dns_proto::RData::Txt(text).to_string(),
        None => format!("{value:?}"),
    }
}

/// An owner in lower case, so a line and a record compare whatever the case of either.
fn lowered(owner: &str) -> String {
    owner.to_ascii_lowercase()
}

/// Say what [`reconcile`] did, for the operator who runs the restore, into `out`.
pub(crate) fn report(reconciled: &Reconciled, out: &mut dyn Write) -> std::io::Result<()> {
    if !reconciled.added.is_empty() {
        writeln!(
            out,
            "{} records of DNS-01 challenges got a line in pki/acme/challenges.toml, so the \
             server removes them",
            reconciled.added.len()
        )?;
    }
    if !reconciled.dropped.is_empty() {
        writeln!(
            out,
            "{} lines of pki/acme/challenges.toml went, because no held add of the restored \
             ledger names their record",
            reconciled.dropped.len()
        )?;
    }
    for id in &reconciled.wordless {
        writeln!(
            out,
            "the add {id} of the restored ledger holds no record in words, so it got no line. \
             Look for its record among the TXT records below"
        )?;
    }
    if reconciled.candidates.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "these TXT records can be left from a DNS-01 challenge. Check each one, and delete it \
         only where you know that nothing else uses it:"
    )?;
    for candidate in &reconciled.candidates {
        writeln!(
            out,
            "  {} TXT {} in zone {}",
            candidate.owner, candidate.text, candidate.zone
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use config::{
        ChangeOrigin, Command, CommandId, ConfigManager, Decided, Payload, Roots, Source,
    };
    use tadoru_core::UnixSeconds;

    /// A value of a challenge.
    const VALUE: &str = "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
    /// Another value of a challenge.
    const OTHER: &str = "AeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk";
    /// `node.toml` asking for dns-01 for `example.test`.
    const DNS01: &str = "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                         acme_challenge = \"dns-01\"\nacme_names = [\"example.test\"]\n";

    /// A state root and a configuration root under `dir`, with a zone of `example.test` that holds
    /// `lines`, and `node.toml` asking for dns-01 for `example.test`. It gives the configuration
    /// that runs, read back.
    fn configured(dir: &tempfile::TempDir, lines: &str) -> (Roots, settings::Unserved) {
        configured_with(dir, lines, "", DNS01)
    }

    /// [`configured`], with a zone of `challenges.example.org` that holds `target` where it is not
    /// empty, and `node` as `node.toml`.
    fn configured_with(
        dir: &tempfile::TempDir,
        lines: &str,
        target: &str,
        node: &str,
    ) -> (Roots, settings::Unserved) {
        let decided = |name: &str| Decided {
            path: dir.path().join(name),
            source: Source::Flag,
        };
        let roots = Roots {
            config: decided("config"),
            state: decided("state"),
            runtime: decided("run"),
        };
        config::prepare(&roots).unwrap();
        state::state_file::testing::state_file(&roots.state.path).unwrap();
        let manager = ConfigManager::open(&roots).unwrap();
        manager.adopt(UnixSeconds::new(100)).unwrap();
        let file = |path: &str, content: String| Payload::CreateFile {
            path: std::path::PathBuf::from(path),
            content,
        };
        let records = format!(
            "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
             ns IN A 192.0.2.1\n{lines}"
        );
        let mut files = vec![
            file(
                "zones/example-test/zone.toml",
                "name = \"example.test\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n".into(),
            ),
            file("zones/example-test/records.zone", records),
            Payload::ReplaceFile {
                path: std::path::PathBuf::from("node.toml"),
                content: node.into(),
            },
        ];
        if !target.is_empty() {
            files.push(file(
                "zones/challenges-example-org/zone.toml",
                "name = \"challenges.example.org\"\nkind = \"primary\"\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n".into(),
            ));
            files.push(file(
                "zones/challenges-example-org/records.zone",
                format!(
                    "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                     ns IN A 192.0.2.2\n{target}"
                ),
            ));
        }
        let command = Command {
            id: CommandId::new("set-up").unwrap(),
            origin: ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: Payload::Batch(files),
        };
        let revision = manager
            .submit(command, UnixSeconds::new(150))
            .unwrap()
            .revision;
        let snapshot = manager.snapshot_of(revision).unwrap();
        (roots, snapshot)
    }

    /// The add `name` of `value` in zone `zone` in the ledger, applied and held.
    fn held_add(control: &state::ControlStore, name: &str, zone: &str, value: &str) {
        let origin = ChangeOrigin::Acme { zone: zone.into() };
        let entry = state::AcmeEntry {
            action: state::AcmeAction::Add,
            digest: [7; 32],
        };
        let record = state::AcmeTxt {
            zone: zone.into(),
            owner: "_acme-challenge.example.test.".into(),
            value: value.into(),
        };
        let id = CommandId::new(name).unwrap();
        control
            .record_acme(
                &id,
                &origin,
                &tadoru_core::Acting::server(),
                name,
                &entry,
                &record,
                UnixSeconds::new(200),
            )
            .unwrap();
        control
            .set_state(
                &id,
                tadoru_core::CommandState::Activated,
                None,
                UnixSeconds::new(210),
            )
            .unwrap();
    }

    /// A line of the record of `value` in `example-test`, added by `add`.
    fn line(add: &str, value: &str) -> ChallengeLine {
        ChallengeLine {
            name: Some(String::from("example.test")),
            zone: String::from("example-test"),
            owner: String::from("_acme-challenge.example.test."),
            value: value.to_owned(),
            placement: Some(String::from("00ff")),
            add: add.to_owned(),
            removal: None,
        }
    }

    /// A candidate at the owner of `example.test` in `zone`, with the data `text`.
    fn candidate(zone: &str, text: &str) -> Candidate {
        Candidate {
            zone: zone.to_owned(),
            owner: String::from("_acme-challenge.example.test."),
            text: text.to_owned(),
        }
    }

    /// A line stays where a held add has its id and the same record, whatever the case of its
    /// owner, and a held add with no such line gets one. A line goes and its record is listed where
    /// no held add names it, where the record differs, and where another line took the add. A
    /// line of a held add in another zone does not hide a record of this zone. A TXT record at the
    /// owner that no line names is listed, once. A second run does nothing more.
    #[test]
    fn the_lines_and_the_held_adds_are_held_to_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let (roots, snapshot) = configured(
            &dir,
            &format!(
                "_acme-challenge 60 IN TXT \"{VALUE}\"\n_acme-challenge 60 IN TXT \"by-hand\"\n\
                 _acme-challenge 60 IN TXT \"{OTHER}\"\n"
            ),
        );
        let control = state::state_file::testing::control(&roots.state.path).unwrap();
        held_add(&control, "acme:kept", "example-test", VALUE);
        held_add(&control, "acme:lineless", "example-test", "lineless-value");
        held_add(&control, "acme:other-words", "example-test", "ledger-value");
        held_add(&control, "acme:old-zone", "old-zone", OTHER);
        let store = Store::new(&roots.state.path);
        let mut kept = line("acme:kept", VALUE);
        kept.owner = String::from("_ACME-Challenge.Example.Test.");
        let mut old_zone = line("acme:old-zone", OTHER);
        old_zone.zone = String::from("old-zone");
        let lines = [
            kept.clone(),
            line("acme:gone", "stale"),
            line("acme:other-words", "line-value"),
            line("acme:kept", VALUE),
            old_zone.clone(),
        ];
        store.write_challenges(&lines).unwrap();

        let reconciled = reconcile(&roots.state.path, &control, &snapshot).unwrap();
        let restored = |add: &str, value: &str| ChallengeLine {
            name: None,
            placement: None,
            ..line(add, value)
        };
        assert_eq!(
            reconciled.added,
            [
                restored("acme:lineless", "lineless-value"),
                restored("acme:other-words", "ledger-value")
            ]
        );
        assert_eq!(
            reconciled.dropped,
            [
                line("acme:gone", "stale"),
                line("acme:other-words", "line-value"),
                line("acme:kept", VALUE)
            ]
        );
        let quoted = |value: &str| format!("\"{value}\"");
        let expected = [
            candidate("example-test", &quoted(OTHER)),
            candidate("example-test", &quoted(VALUE)),
            candidate("example-test", &quoted("by-hand")),
            candidate("example-test", &quoted("line-value")),
            candidate("example-test", &quoted("stale")),
        ];
        assert_eq!(reconciled.candidates, expected);
        assert_eq!(
            store.challenges().unwrap(),
            [
                kept,
                old_zone,
                restored("acme:lineless", "lineless-value"),
                restored("acme:other-words", "ledger-value")
            ]
        );

        let again = reconcile(&roots.state.path, &control, &snapshot).unwrap();
        assert!(again.added.is_empty() && again.dropped.is_empty());
        let expected = [
            candidate("example-test", &quoted(OTHER)),
            candidate("example-test", &quoted("by-hand")),
        ];
        assert_eq!(again.candidates, expected);
    }

    /// Only the line of an activated add hides its record from the candidates. The line of an add
    /// that is received, or that failed and is still held, stays, and its record is listed,
    /// because the recovery of a start can settle such an add as failed and its removal then
    /// proves nothing. The line of an add that its removal let go goes, and its record is listed.
    #[cfg(debug_assertions)]
    #[test]
    fn only_the_line_of_an_activated_add_hides_its_record() {
        let dir = tempfile::tempdir().unwrap();
        let standing: String = ["received", "failed", "activated", "released"]
            .iter()
            .map(|value| format!("_acme-challenge 60 IN TXT \"{value}\"\n"))
            .collect();
        let (roots, snapshot) = configured(&dir, &standing);
        let control = state::state_file::testing::control(&roots.state.path).unwrap();
        for name in ["received", "failed", "activated", "released"] {
            held_add(&control, &format!("acme:{name}"), "example-test", name);
        }
        let id = |name: &str| CommandId::new(format!("acme:{name}")).unwrap();
        let ledger = control.lock_for_tests();
        ledger
            .execute(
                "UPDATE commands SET state = 'received', finished_at = NULL WHERE id = ?1",
                [id("received").as_str()],
            )
            .unwrap();
        drop(ledger);
        control
            .set_state(
                &id("failed"),
                tadoru_core::CommandState::Failed,
                Some("place held"),
                UnixSeconds::new(220),
            )
            .unwrap();
        let origin = ChangeOrigin::Acme {
            zone: "example-test".into(),
        };
        let removal = state::AcmeEntry {
            action: state::AcmeAction::Remove {
                add: id("released"),
            },
            digest: [7; 32],
        };
        let words = state::AcmeTxt {
            zone: "example-test".into(),
            owner: "_acme-challenge.example.test.".into(),
            value: "released".into(),
        };
        let removing = CommandId::new("acme:removing").unwrap();
        control
            .record_acme(
                &removing,
                &origin,
                &tadoru_core::Acting::server(),
                "removing",
                &removal,
                &words,
                UnixSeconds::new(230),
            )
            .unwrap();
        control
            .set_state(
                &removing,
                tadoru_core::CommandState::Activated,
                None,
                UnixSeconds::new(240),
            )
            .unwrap();
        let store = Store::new(&roots.state.path);
        let lines: Vec<ChallengeLine> = ["received", "failed", "activated", "released"]
            .iter()
            .map(|name| line(&format!("acme:{name}"), name))
            .collect();
        store.write_challenges(&lines).unwrap();

        let reconciled = reconcile(&roots.state.path, &control, &snapshot).unwrap();
        let quoted = |value: &str| candidate("example-test", &format!("\"{value}\""));
        assert_eq!(
            reconciled.candidates,
            [quoted("failed"), quoted("received"), quoted("released")]
        );
        assert_eq!(reconciled.dropped, [line("acme:released", "released")]);
        assert_eq!(store.challenges().unwrap(), lines[..3]);
    }

    /// A held add that the ledger keeps without its record in words gets no line, the report names
    /// it by its id, and the reconcile goes on.
    #[cfg(debug_assertions)]
    #[test]
    fn a_held_add_without_words_is_named_and_gets_no_line() {
        let dir = tempfile::tempdir().unwrap();
        let (roots, snapshot) = configured(&dir, "");
        let control = state::state_file::testing::control(&roots.state.path).unwrap();
        held_add(&control, "acme:wordless", "example-test", VALUE);
        control
            .lock_for_tests()
            .execute(
                "UPDATE acme_records SET zone = NULL, owner = NULL, value = NULL",
                [],
            )
            .unwrap();
        let reconciled = reconcile(&roots.state.path, &control, &snapshot).unwrap();
        assert_eq!(reconciled.wordless, ["acme:wordless"]);
        assert!(reconciled.added.is_empty());
        assert!(
            Store::new(&roots.state.path)
                .challenges()
                .unwrap()
                .is_empty()
        );
        let mut out = Vec::new();
        report(&reconciled, &mut out).unwrap();
        let said = String::from_utf8(out).unwrap();
        assert!(said.contains("the add acme:wordless"), "{said}");
    }

    /// Every TXT record at the owner is listed, in the form a zone file writes it: a record of two
    /// strings, and a record with a byte outside printable ASCII, escaped. The list holds for a
    /// configuration with another challenge than dns-01 too, because a server can switch.
    #[test]
    fn every_txt_record_at_the_owner_is_listed_as_a_zone_file_writes_it() {
        let dir = tempfile::tempdir().unwrap();
        let http01 = "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
                      acme_challenge = \"http-01\"\nacme_http_listen = [\"127.0.0.1:8080\"]\n\
                      acme_names = [\"example.test\"]\n";
        let (roots, snapshot) = configured_with(
            &dir,
            "_acme-challenge 60 IN TXT \"split\" \"in two\"\n\
             _acme-challenge 60 IN TXT \"esc\\027ape \\\"q\\\" \\\\\"\n",
            "",
            http01,
        );
        let control = state::state_file::testing::control(&roots.state.path).unwrap();
        let reconciled = reconcile(&roots.state.path, &control, &snapshot).unwrap();
        let expected = [
            candidate("example-test", "\"esc\\027ape \\\"q\\\" \\\\\""),
            candidate("example-test", "\"split\" \"in two\""),
        ];
        assert_eq!(reconciled.candidates, expected);
        let mut out = Vec::new();
        report(&reconciled, &mut out).unwrap();
        let said = String::from_utf8(out).unwrap();
        assert!(
            said.contains(
                "  _acme-challenge.example.test. TXT \"split\" \"in two\" in zone example-test"
            ),
            "{said}"
        );
    }

    /// Behind a CNAME of `_acme-challenge`, the candidates are the TXT records at its target in the
    /// other zone.
    #[test]
    fn the_candidates_follow_the_alias_of_the_challenge() {
        let dir = tempfile::tempdir().unwrap();
        let (roots, snapshot) = configured_with(
            &dir,
            "_acme-challenge IN CNAME _acme-challenge.challenges.example.org.\n",
            &format!("_acme-challenge 60 IN TXT \"{VALUE}\"\n"),
            DNS01,
        );
        let control = state::state_file::testing::control(&roots.state.path).unwrap();
        let reconciled = reconcile(&roots.state.path, &control, &snapshot).unwrap();
        let candidate = Candidate {
            zone: String::from("challenges-example-org"),
            owner: String::from("_acme-challenge.challenges.example.org."),
            text: format!("\"{VALUE}\""),
        };
        assert_eq!(reconciled.candidates, [candidate]);
    }

    /// The value of a line is written as a zone file writes TXT data, with its escapes, and in
    /// strings of 255 octets at most.
    #[test]
    fn a_value_is_written_as_txt_data() {
        assert_eq!(text_of("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(text_of(""), "\"\"");
        let long = "x".repeat(300);
        assert_eq!(
            text_of(&long),
            format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45))
        );
    }
}
