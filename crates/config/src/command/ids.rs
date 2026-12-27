//! The identifiers of commands, derived from what a command carries, and the words that the audit
//! log shows for it.

use sha2::Digest as _;
use tadoru_core::{CommandId, Revision};

use super::{Against, Payload};
use crate::generation::FileSet;

/// An identifier for a command, from what it carries and what is running.
///
/// Derived rather than chosen, for the submitters that have nothing to choose
/// from: the file watcher, and an API request with no key. The command line with the server
/// stopped puts the moment of its run in place of the revision, so each run is its own command.
/// Two properties matter and both come from what goes into it. Submitting the same change twice at the same
/// revision is one command, so a retry after a timeout is answered rather than
/// applied again. And the same content at a **later** revision is a different
/// command, so saving A, then B, then A again applies all three.
///
/// `prefix` says which submitter it was, which is what keeps the two from
/// colliding on one identifier for one change.
///
/// A refusal of such a command can come from the machine rather than the change, so a submitter
/// can ask for it to be judged again as an attempt of the same identifier.
///
/// A bare number is no revision. A salt goes through [`command_id_salted`]:
///
/// ```compile_fail
/// let payload = config::Payload::Rollback { to: tadoru_core::Revision::new(1) };
/// let _ = config::command_id("api", &payload, 12_u64);
/// ```
///
/// The same lines with a revision build:
///
/// ```
/// let payload = config::Payload::Rollback { to: tadoru_core::Revision::new(1) };
/// let _ = config::command_id("api", &payload, tadoru_core::Revision::new(12));
/// ```
pub fn command_id(prefix: &str, payload: &Payload, revision: Revision) -> CommandId {
    command_id_salted(prefix, payload, revision.value())
}

/// The identifier of [`command_id`], with `salt` in place of the revision: the eight bytes of the
/// salt, little end first, where the revision goes. The command line with the server stopped
/// puts a salt of its run there, which is no revision, so each run is its own command.
pub fn command_id_salted(prefix: &str, payload: &Payload, salt: u64) -> CommandId {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(salt.to_le_bytes());
    hash_payload(payload, &mut hasher);
    named(prefix, hasher)
}

/// The identifier of a change without a key, written against `against`: the change and every tag
/// it names, with the words of what was sent. A change against the tag of revision 12 with one
/// record is another command than the same change against revision 12 with another record, so a
/// refusal of a tag from before a restore does not answer the change against the tag of a new read.
/// A bare retry with the same tags is still one command.
pub fn command_id_against(prefix: &str, payload: &Payload, against: &Against) -> CommandId {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tadoru/command-against/1");
    hasher.update(
        u64::try_from(against.tags.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    for tag in &against.tags {
        hasher.update(tag.revision.value().to_le_bytes());
        hasher.update(tag.record);
    }
    hasher.update(
        u64::try_from(against.said.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(against.said.as_bytes());
    hash_payload(payload, &mut hasher);
    named(prefix, hasher)
}

/// What the identifier of one try of the sync of a secondary catalog zone is made of
/// ([`catalog_sync_id`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SyncParts<'a> {
    pub catalog: &'a zone::ZoneId,
    /// The serial of the copy of the catalog that the plan read.
    pub serial: dns_proto::Serial,
    /// The digest of the content of that copy ([`zone::Zone::digest`]).
    pub copy: [u8; 32],
    /// The tag of the revision in force, or `None` where its record does not read.
    pub base: Option<super::RecordTag>,
    /// The digest of the plan.
    pub plan: [u8; 32],
    /// The digest of the plan that the try releases.
    pub release: Option<[u8; 32]>,
    /// The number of the try.
    pub attempt: u32,
}

/// The identifier of one try of the sync of a secondary catalog zone.
///
/// A sync is no command of an operator, so its identifier comes from what the sync reads. Each part
/// has its reason. The same try, on the same base and the same copy, is one command, so a retry
/// after a crash between the submit and its answer gets the first answer and writes nothing. A new
/// base is another command, as after a rollback, a restore or a revision that ends a clash, so the
/// sync runs again on the same copy. The serial alone does not name a copy, so the digest of the
/// copy goes in too. A release is another command than the plan that waited. And a try that a
/// check refused is spent, so the caller takes the next number. Each part goes in through
/// [`field`], with a mark for each part that can be absent, so no two lists of parts give one
/// stream.
pub(crate) fn catalog_sync_id(parts: &SyncParts<'_>) -> CommandId {
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tadoru/catalog-sync/1");
    field(parts.catalog.as_str().as_bytes(), &mut hasher);
    field(&parts.serial.value().to_le_bytes(), &mut hasher);
    field(&parts.copy, &mut hasher);
    match &parts.base {
        Some(base) => {
            field(b"base", &mut hasher);
            field(&base.revision.value().to_le_bytes(), &mut hasher);
            field(&base.record, &mut hasher);
        }
        None => field(b"no base", &mut hasher),
    }
    field(&parts.plan, &mut hasher);
    match &parts.release {
        Some(release) => {
            field(b"release", &mut hasher);
            field(release, &mut hasher);
        }
        None => field(b"no release", &mut hasher),
    }
    field(&parts.attempt.to_le_bytes(), &mut hasher);
    named("catalog", hasher)
}

/// A hash, as the identifier a submitter is known by.
fn named(prefix: &str, hasher: sha2::Sha256) -> CommandId {
    use sha2::Digest as _;

    let digest: [u8; 32] = hasher.finalize().into();
    let hex: String = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    CommandId::new(format!("{prefix}:{hex}")).unwrap_or_else(|| {
        // The format above is never empty and never long, so this cannot run. It
        // is here because the alternative is `expect`, which the workspace lints
        // deny outside tests.
        CommandId::new("derived").unwrap_or_else(|| unreachable!("seven characters"))
    })
}

/// An identifier from a key the client chose and the change it asked for.
///
/// The key alone would let one key answer for two different changes: a client
/// that reuses a key by mistake would be told its second change was applied when
/// the first one was. The revision is deliberately **not** in here. A client
/// retrying after a timeout does not know whether its first attempt moved the
/// revision, and an identifier that changed with it would apply the change twice.
/// Found by review.
pub fn command_id_for_key(prefix: &str, key: &str, payload: &Payload) -> CommandId {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"keyed");
    field(key.as_bytes(), &mut hasher);
    hash_payload(payload, &mut hasher);
    named(prefix, hasher)
}

/// Everything a payload carries, into a hash.
///
/// Paths go in as **bytes** rather than through `Display`, which is lossy: two
/// different paths can display the same, and two different changes would then
/// share an identifier and one of them would be answered as a repeat of the
/// other. Every member of a batch goes in with its content, for the same reason.
/// Found by review.
pub(crate) fn hash_payload(payload: &Payload, hasher: &mut sha2::Sha256) {
    use sha2::Digest as _;

    match payload {
        Payload::Set {
            path,
            setting,
            value,
        } => {
            hasher.update(b"set");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(setting.as_bytes(), hasher);
            field(value.as_bytes(), hasher);
        }
        // Its own tag, which no other tag starts with or is the start of, so an `Unset` is never
        // the same command as a `Set` or any other change.
        Payload::Unset { path, setting } => {
            hasher.update(b"unset");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(setting.as_bytes(), hasher);
        }
        Payload::ReplaceFile { path, content } => {
            hasher.update(b"replace");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(content.as_bytes(), hasher);
        }
        Payload::CreateFile { path, content } => {
            hasher.update(b"create");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(content.as_bytes(), hasher);
        }
        // Tags of their own, which no other tag starts with or is the start of: the bytes variants
        // refuse what their text twins take, so the same bytes are never the same command.
        Payload::ReplaceBytes { path, content } => {
            hasher.update(b"bytes-replace");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(content, hasher);
        }
        Payload::CreateBytes { path, content } => {
            hasher.update(b"bytes-create");
            field(path.as_os_str().as_encoded_bytes(), hasher);
            field(content, hasher);
        }
        Payload::DeleteFile { path } => {
            hasher.update(b"delete");
            field(path.as_os_str().as_encoded_bytes(), hasher);
        }
        Payload::Batch(members) => {
            hasher.update(b"batch");
            hasher.update((members.len() as u64).to_le_bytes());
            for member in members {
                hash_payload(member, hasher);
            }
        }
        Payload::Rollback { to } => {
            hasher.update(b"rollback");
            hasher.update(to.value().to_le_bytes());
        }
        Payload::Adopt => hasher.update(b"adopt"),
        Payload::Checkpoint { zone, head } => {
            hasher.update(b"checkpoint");
            field(zone.as_str().as_bytes(), hasher);
            hasher.update(head.journal);
            hasher.update(head.sequence.to_le_bytes());
            hasher.update(head.checksum);
        }
        // The files and every field of the thaw, so a thaw of other files or at another serial
        // is another command.
        Payload::Thaw { zone, files, thaw } => {
            hasher.update(b"thaw");
            field(zone.as_str().as_bytes(), hasher);
            hasher.update((files.len() as u64).to_le_bytes());
            for member in files {
                hash_payload(member, hasher);
            }
            hasher.update(thaw.sequence.to_le_bytes());
            hasher.update(thaw.serial_before.value().to_le_bytes());
            hasher.update(thaw.serial_after.value().to_le_bytes());
            hasher.update(thaw.time.to_le_bytes());
            hasher.update(thaw.command);
        }
        // Every part of the update, so two different updates of one zone never share an
        // identifier. Review found the zone alone hashed, and a second update answered as the
        // first. An update makes no revision, so the salt of a revision does not tell them apart.
        Payload::ZoneUpdate {
            zone,
            update,
            sender,
            transport,
        } => {
            hasher.update(b"zone-update");
            field(zone.as_str().as_bytes(), hasher);
            hash_update(update, hasher);
            field(sender.address().to_string().as_bytes(), hasher);
            field(transport.label().as_bytes(), hasher);
            signer(sender, hasher);
        }
        Payload::AcmeRecord(record) => record.hash(hasher),
        Payload::RecordChange(change) => change.hash(hasher),
        Payload::ConvertZone(convert) => convert.hash(hasher),
        Payload::CatalogSync { catalog, release } => {
            hasher.update(b"catalog-sync");
            field(catalog.as_str().as_bytes(), hasher);
            field(
                release
                    .as_ref()
                    .map_or(&[][..], |digest| &digest.as_bytes()[..]),
                hasher,
            );
            hasher.update([u8::from(release.is_some())]);
        }
        Payload::SerialMove { zone } => {
            hasher.update(b"serial-move");
            field(zone.as_str().as_bytes(), hasher);
        }
        Payload::RecordExpiry {
            zone,
            through,
            removed,
        } => {
            hasher.update(b"record-expiry");
            field(zone.as_str().as_bytes(), hasher);
            field(&through.get().to_be_bytes(), hasher);
            field(&removed.to_be_bytes(), hasher);
        }
    }
}

/// The zone section, the prerequisites and the update records of an update, into a hash. Each
/// part with a tag and its fields in a fixed order, and each name and record in its wire form.
fn hash_update(update: &dns_proto::Update<'_>, hasher: &mut sha2::Sha256) {
    use dns_proto::{Prerequisite, UpdateRecord};
    let name = |name: &dns_proto::Name<'_>, hasher: &mut sha2::Sha256| {
        let mut bytes = Vec::new();
        name.write(&mut bytes);
        field(&bytes, hasher);
    };
    let record = |record: &dns_proto::Record<'_>, hasher: &mut sha2::Sha256| {
        let mut bytes = Vec::new();
        // A record that does not write is hashed by its debug form, which still differs where
        // the records do. `Update::parse` read each one, so none fails today.
        match record.write(&mut bytes) {
            Ok(()) => field(&bytes, hasher),
            Err(_) => field(format!("{record:?}").as_bytes(), hasher),
        }
    };
    let zone = update.zone();
    name(&zone.name, hasher);
    hasher.update(zone.qtype.value().to_le_bytes());
    hasher.update(zone.qclass.value().to_le_bytes());
    hasher.update((update.prerequisites().len() as u64).to_le_bytes());
    for condition in update.prerequisites() {
        match condition {
            Prerequisite::InUse(owner) => {
                hasher.update(b"in-use");
                name(owner, hasher);
            }
            Prerequisite::Exists { name: owner, rtype } => {
                hasher.update(b"exists");
                name(owner, hasher);
                hasher.update(rtype.value().to_le_bytes());
            }
            Prerequisite::NotInUse(owner) => {
                hasher.update(b"not-in-use");
                name(owner, hasher);
            }
            Prerequisite::Absent { name: owner, rtype } => {
                hasher.update(b"absent");
                name(owner, hasher);
                hasher.update(rtype.value().to_le_bytes());
            }
            Prerequisite::Holds(held) => {
                hasher.update(b"holds");
                record(held, hasher);
            }
        }
    }
    hasher.update((update.updates().len() as u64).to_le_bytes());
    for change in update.updates() {
        match change {
            UpdateRecord::Add(added) => {
                hasher.update(b"add");
                record(added, hasher);
            }
            UpdateRecord::DeleteName(owner) => {
                hasher.update(b"delete-name");
                name(owner, hasher);
            }
            UpdateRecord::DeleteSet { name: owner, rtype } => {
                hasher.update(b"delete-set");
                name(owner, hasher);
                hasher.update(rtype.value().to_le_bytes());
            }
            UpdateRecord::DeleteRecord(deleted) => {
                hasher.update(b"delete-record");
                record(deleted, hasher);
            }
        }
    }
}

/// The name of the adoption of `files` as revision `next`.
///
/// Bytes and lengths, not `to_string_lossy` and a separator. Two config roots that differ only
/// outside UTF-8, or whose names and contents happen to line up across the separator, would
/// otherwise share a name. Found by review. The number is in it so that a refused attempt does not
/// name the next one.
pub(super) fn adopt_id(files: &FileSet, next: u64) -> Option<CommandId> {
    use sha2::Digest as _;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"tadoru/adopt/2");
    hasher.update(next.to_le_bytes());
    for (path, (contents, _)) in files {
        field(path.as_os_str().as_encoded_bytes(), &mut hasher);
        field(contents, &mut hasher);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    let hex: String = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    CommandId::new(format!("adopt:{hex}"))
}

/// One field into a hash, with its length in front.
///
/// A separator byte is not enough, because a field can contain that byte: review
/// showed two different payload lists producing one byte stream that way. A
/// length cannot be forged by the content that follows it, and it is written as a
/// fixed eight bytes so a 32-bit build hashes the same as a 64-bit one.
pub(super) fn field(bytes: &[u8], hasher: &mut sha2::Sha256) {
    use sha2::Digest as _;

    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// How many members of a batch the audit row names before the count takes over.
pub(super) const SUMMARY_SHOWN: usize = 10;

/// How many bytes of member names the audit row holds before the count takes over.
///
/// A count of members is not a bound on length: a path holds 255 bytes per component, so ten of
/// them pass `state::control::MAX_TEXT` on their own and the row is cut mid-path again. Review
/// found the count alone. Well under that limit, because the row also carries the words around
/// the list.
const SUMMARY_BYTES: usize = 1024;

/// The start of the summary of every sync of a secondary catalog zone, which names its catalog
/// next. The row of a command keeps its summary and no payload, so a start tells a staged sync by
/// it. No other payload gives a summary that starts so.
pub(crate) const SYNC_SUMMARY: &str = "sync the members of the secondary catalog zone ";

/// What the audit log shows for a payload.
pub(crate) fn summarize(payload: &Payload) -> String {
    // The address of the console, in whatever file and spelling: a refused change keeps its row, and its
    // text can hold a secret. The file that says how people sign in has the first arms below.
    match payload {
        Payload::Set {
            path,
            setting,
            value,
        } if !settings::sign_in::is_its_name(path) => {
            if let Some(name) = settings::login_input::withheld_name(path, setting, Some(value)) {
                return format!("set {name} in {}, with its value left out", path.display());
            }
        }
        Payload::Unset { path, setting } if !settings::sign_in::is_its_name(path) => {
            if let Some(name) = settings::login_input::withheld_name(path, setting, None) {
                return format!("put {name} back to its default in {}", path.display());
            }
        }
        _ => {}
    }
    match payload {
        // Somebody can paste a secret into any key of the file that says how people sign in, so its
        // row holds no value, and no name of a setting that is not known.
        Payload::Set { path, setting, .. } if settings::sign_in::is_its_name(path) => format!(
            "set {} in {}, with its value left out",
            settings::sign_in::shown_setting(setting),
            path.display()
        ),
        Payload::Unset { path, setting } if settings::sign_in::is_its_name(path) => format!(
            "put {} back to its default in {}",
            settings::sign_in::shown_setting(setting),
            path.display()
        ),
        // A value of a setting of transfers over TLS is left out, by its setting or by a key
        // inside it, before anything shows it: it can be a key pasted into the wrong field. The
        // generation holds the file whole either way.
        Payload::Set {
            path,
            setting,
            value,
        } if settings::xot_input::at_setting(setting) || settings::xot_input::in_value(value) => {
            let set = format!(
                "set {} in {}, with its value left out",
                settings::xot_input::shown_setting(setting),
                path.display()
            );
            match settings::edit::taken_out_places(path, setting, value) {
                Some(words) => format!("{words}, and {set}"),
                None => set,
            }
        }
        // A value that does not decode as its setting is left out, as its refusal leaves it out:
        // it can be a key pasted into the wrong field, and the row is listed to a viewer.
        Payload::Set {
            path,
            setting,
            value,
        } if !settings::decode_words::decodes(path, setting, value) => {
            let set = format!(
                "set {setting} in {}, with its value left out",
                path.display()
            );
            match settings::edit::taken_out_places(path, setting, value) {
                Some(words) => format!("{words}, and {set}"),
                None => set,
            }
        }
        // A table of a secondary catalog zone that takes settings out shows them, and not the
        // member of the body that names them, which no file holds.
        Payload::Set {
            path,
            setting,
            value,
        } => settings::edit::taken_out_summary(path, setting, value)
            .unwrap_or_else(|| format!("set {setting} to {value} in {}", path.display())),
        // A key inside a setting of transfers over TLS is shown by the setting alone.
        Payload::Unset { path, setting } => format!(
            "put {} back to its default in {}",
            settings::xot_input::shown_setting(setting),
            path.display()
        ),
        Payload::ReplaceFile { path, .. } => format!("replace {}", path.display()),
        Payload::CreateFile { path, .. } => format!("create {}", path.display()),
        Payload::ReplaceBytes { path, .. } => format!("replace {} with bytes", path.display()),
        Payload::CreateBytes { path, .. } => format!("create {} with bytes", path.display()),
        Payload::DeleteFile { path } => format!("delete {}", path.display()),
        Payload::Batch(members) => {
            // The first few, by count and by length, and then a count of the rest. The first
            // member is always named, because a row that names nothing says less than a row that
            // is long. A whole list is cut at `state::control::MAX_TEXT`
            // on the way into the audit row, and the cut lands wherever it lands: one save that
            // changes fifty zones left a row ending in half a path. Review found it. What the
            // revision changed is in the generation either way, so the row is a pointer rather
            // than the record.
            let mut inner: Vec<String> = Vec::new();
            let mut bytes = 0usize;
            for member in members.iter().take(SUMMARY_SHOWN) {
                let text = summarize(member);
                bytes += text.len();
                if bytes > SUMMARY_BYTES && !inner.is_empty() {
                    break;
                }
                inner.push(text);
            }
            let rest = members.len().saturating_sub(inner.len());
            let shown = inner.join(", ");
            // A key that a member past the cut takes out of a table of a catalog is named all the
            // same, first, so a cut of a long row keeps it: the row says each key that the
            // revision drops.
            let dropped: Vec<String> = members
                .iter()
                .skip(inner.len())
                .filter_map(|member| match member {
                    Payload::Set {
                        path,
                        setting,
                        value,
                    } => settings::edit::taken_out_places(path, setting, value),
                    _ => None,
                })
                .collect();
            let dropped = match dropped.is_empty() {
                true => String::new(),
                false => format!(", which {}", dropped.join(", ")),
            };
            match rest {
                0 => format!("batch of {}: {shown}", members.len()),
                rest => format!(
                    "batch of {}{dropped}: {shown} and {rest} more",
                    members.len()
                ),
            }
        }
        Payload::Rollback { to } => format!("roll back to revision {to}"),
        Payload::Adopt => "adopt the configuration files as they are".to_string(),
        Payload::Checkpoint { zone, head } => {
            format!("checkpoint zone {zone} at update {}", head.sequence)
        }
        Payload::Thaw { zone, files, thaw } => format!(
            "thaw zone {zone} at serial {}, from the freeze at serial {}, with {} files changed",
            thaw.serial_after,
            thaw.serial_before,
            files.len()
        ),
        // With one digest of the update, the transport, and the key and the relay of the sender
        // where there are any, so the row of a command says which change it was, and a repeated
        // identifier with other content, another transport or another key is told apart
        // (`command/journal/updates.rs`). The address of the sender stays out, even of the
        // digest: the row is kept, backed up and listed by the audit, and an IPv4 address in a digest is found by
        // trying each of the 2^32, which would reach a backup where `store_clients` is off
        // (`docs/server/query-log.md`). An update id is random and made by the server, so no sender
        // reuses one. Nothing reads the summary back but that comparison.
        Payload::ZoneUpdate {
            zone,
            update,
            sender,
            transport,
        } => {
            let mut hasher = sha2::Sha256::new();
            hash_update(update, &mut hasher);
            field(transport.label().as_bytes(), &mut hasher);
            signer(sender, &mut hasher);
            let digest: String = hasher.finalize()[..8]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            format!("update the records of zone {zone} ({digest})")
        }
        Payload::AcmeRecord(record) => record.summary(),
        Payload::RecordChange(change) => change.summary(),
        Payload::ConvertZone(convert) => convert.summary(),
        Payload::CatalogSync { catalog, release } => match release {
            Some(digest) => format!("{SYNC_SUMMARY}{catalog}, releasing the plan {digest}"),
            None => format!("{SYNC_SUMMARY}{catalog}"),
        },
        Payload::SerialMove { zone } => {
            format!("move the serial of zone {zone} past the serial that it served")
        }
        Payload::RecordExpiry {
            zone,
            through,
            removed,
        } => format!(
            "remove {removed} {} of zone {zone} whose expiry time is at or before {}",
            if *removed == 1 { "record" } else { "records" },
            file_io::moment::to_datetime(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(through.get())
            )
        ),
    }
}

/// The key and the relay of `sender`, where they say more than an unsigned sender does: the name of
/// the key that signed, and a mark for a relayed datagram. An unsigned sender adds nothing, so the
/// id and the summary of an unsigned update are those of a build before keys, and a row of such a
/// build answers it. A key name is not secret.
fn signer(sender: &zone::Sender, hasher: &mut sha2::Sha256) {
    if let Some(key) = sender.key() {
        hasher.update(b"key");
        field(key.to_string().as_bytes(), hasher);
    }
    if sender.way() == zone::Transport::Relayed {
        hasher.update(b"relayed");
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
