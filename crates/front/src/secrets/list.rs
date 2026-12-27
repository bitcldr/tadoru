//! What the list of all secrets says of each kind that no account holds.
//!
//! The two passwords and the client secret come from the book of a running server, or from a read
//! of their files with the server stopped. For each other kind the look goes over the entries of
//! the files and opens no file of a key, so no byte of one is ever in the memory of the server for
//! a list. It reads the entries that name the certificate in force, which hold no secret. Each is
//! judged on its open descriptor first, and read into a buffer that is wiped, since a key can stand
//! at the name of one.
//!
//! Each kind has the rules of the code that reads its files: the files of TSIG, of the signed
//! zones, of the certificates that the server made and the setup token are of the user of the
//! server, with mode 0600, in directories of mode 0700. A key file of a zone has one name. The ACME
//! store checks no owner and no mode, so the look does not either. A bound of a size and the rule of
//! `current` are those of the reader itself. A kind with several keys in
//! force has one row: the newest time, or the first fault in the order of the names.
//!
//! The look takes no lock and changes nothing. A file that goes while it looks counts as not there.

use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use api::secrets::{Listed, ListedFault, ListedSecret, ListedState};
use config::command::KeyFileFault;
use rustix::fs::{AtFlags, FileType, Mode};
use rustix::io::Errno;
use signer::KeyFile;
use tadoru_core::{SecretFault, ServerSecret, UnixSeconds};
use zeroize::Zeroizing;

use super::files::{Cause, Failed, READ_FLAGS, Step, is_link, judge, judge_kept, service};
use super::{Book, Files, Held, tsig};
use crate::self_signed::{self, Kind};

/// How long one look goes on at most. It asks between two steps, so a step of a disk that hangs
/// outlasts it.
pub const BOUND: Duration = Duration::from_secs(4);
/// How many names one look reads from directories at most.
const MOST_NAMES: usize = KeyFileFault::MOST_NAMES;
/// The entry that names the certificate in force of a store.
const POINTER: &str = "current";
/// The longest such entry of ACME that a look reads, whose store has no bound. A longer one names no
/// directory: no name of one has more than 255 bytes.
const ACME_POINTER_BOUND: u64 = 256;
const KEY: &str = "key.pem";
/// The new key of an ACME account, while the authority may hold either.
const NEXT_KEY: &str = "key.next.pem";

/// The three kinds that the book holds, in the order of the list.
const OF_THE_BOOK: usize = 3;

/// The list of a running server: the book of now, and `keys`, from [`keys`] or [`unfinished`].
pub(super) fn of_book(book: &Book, keys: Vec<Listed>) -> Vec<Listed> {
    held(|secret| state_of(&book.entry(secret).held), keys)
}

/// The list with the server stopped, by a caller that holds the state root. It reads the three
/// files as a start does, wipes each value, and removes nothing.
pub fn stopped(files: &Files) -> Vec<Listed> {
    let keys = keys(files, Instant::now() + BOUND);
    held(|secret| state_of(&files.read(secret)), keys)
}

fn held(state: impl Fn(ServerSecret) -> ListedState, keys: Vec<Listed>) -> Vec<Listed> {
    ListedSecret::ALL
        .into_iter()
        .zip(ServerSecret::all())
        .map(|(secret, name)| Listed {
            secret,
            state: state(name),
        })
        .chain(keys)
        .collect()
}

fn state_of(held: &Held) -> ListedState {
    match held {
        Held::Unset => ListedState::Unset,
        Held::Set { changed_at, .. } => ListedState::Set {
            changed_at: changed_at.and_then(seconds),
        },
        Held::Unreadable(fault) => ListedState::Unreadable(ListedFault::File(*fault)),
    }
}

/// The time of a file in Unix seconds, or `None` before 1970.
pub(super) fn seconds(time: SystemTime) -> Option<UnixSeconds> {
    let since = time.duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(since.as_secs()).ok().map(UnixSeconds::new)
}

/// The kinds that a look at the files answers, in the order of the list.
fn of_the_files() -> impl Iterator<Item = ListedSecret> {
    ListedSecret::ALL.into_iter().skip(OF_THE_BOOK)
}

/// The rows of a look that gave no answer in time.
pub(super) fn unfinished() -> Vec<Listed> {
    let state = ListedState::Unreadable(ListedFault::Unfinished);
    let rows = of_the_files().map(|secret| Listed { secret, state });
    rows.collect()
}

/// Look at the files of each kind that the book does not hold, until `until`. It blocks.
pub(super) fn keys(files: &Files, until: Instant) -> Vec<Listed> {
    let mut look = Look {
        files,
        until,
        names: MOST_NAMES,
    };
    let rows = of_the_files().map(|secret| Listed {
        secret,
        state: match look.at(secret) {
            Ok(None) => ListedState::Unset,
            Ok(Some(changed_at)) => ListedState::Set { changed_at },
            Err(fault) => ListedState::Unreadable(fault),
        },
    });
    rows.collect()
}

/// The time of the newest file of a kind, or `None` where the kind has none.
type Seen = Result<Option<Option<UnixSeconds>>, ListedFault>;

/// Which entries the code that reads a kind takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// Of the user of the server, with the modes 0700 and 0600.
    Kept,
    /// The same, and a file has one name.
    OneName,
    /// Of any owner and mode, with no link followed.
    Any,
}

/// A store whose entry `current` names the key in force.
struct Store<'a> {
    /// Its path from the state root.
    path: &'a [&'a str],
    /// The directory in it that holds the directories of the keys, where that is not the store.
    below: Option<&'a str>,
    rule: Rule,
    /// The longest `current` that names a key.
    pointer: u64,
    /// The largest key, where the reader has a bound.
    key: Option<u64>,
}

struct Look<'a> {
    files: &'a Files,
    until: Instant,
    /// How many names this look can still read.
    names: usize,
}

impl Look<'_> {
    fn at(&mut self, secret: ListedSecret) -> Seen {
        match secret {
            // The book has them.
            ListedSecret::TlsPkcs12Password
            | ListedSecret::OutboundProxyPassword
            | ListedSecret::OidcClientSecret => Ok(None),
            ListedSecret::TsigKeys => {
                let directory = self.directory(&["secrets", "tsig"], Rule::Kept)?;
                let most = Some(tsig::LARGEST as u64);
                self.file_in(directory.as_ref(), tsig::NAME, Rule::Kept, most)
            }
            ListedSecret::AcmeAccountKey => self.accounts(),
            ListedSecret::AcmeCertificateKey => {
                let store = Store {
                    path: &["pki", "acme"],
                    below: Some("certificates"),
                    rule: Rule::Any,
                    pointer: ACME_POINTER_BOUND,
                    key: None,
                };
                self.in_force(&store, |text| {
                    let text = std::str::from_utf8(text).ok()?;
                    acme::store::pointed(text).map(str::to_owned)
                })
            }
            ListedSecret::SelfSignedKey => self.made_here(Kind::SelfSigned),
            ListedSecret::TransferIdentityKey => self.made_here(Kind::TransferClient),
            ListedSecret::ZoneSigningKeys => self.zones(),
            ListedSecret::SetupToken => {
                let root = self.directory(&[], Rule::Any)?;
                self.file_in(root.as_ref(), api::setup::FILE, Rule::Kept, None)
            }
        }
    }

    /// The key of each ACME account, and the new one of a change that did not end. Each directory
    /// of an account must hold its key.
    fn accounts(&mut self) -> Seen {
        let Some(accounts) = self.directory(&["pki", "acme", "accounts"], Rule::Any)? else {
            return Ok(None);
        };
        self.each(&accounts, Rule::Any, |look, account| {
            let key = look.file(account, KEY, Rule::Any, None)?;
            let key = key.ok_or(ListedFault::Missing)?;
            Ok(Some(
                match look.file(account, NEXT_KEY, Rule::Any, None)? {
                    Some(next) => key.max(next),
                    None => key,
                },
            ))
        })
    }

    /// The key file of each zone. A directory with none is of a zone that is not signed any more.
    fn zones(&mut self) -> Seen {
        let Some(zones) = self.directory(&["secrets", "dnssec"], Rule::Kept)? else {
            return Ok(None);
        };
        self.each(&zones, Rule::Kept, |look, zone| {
            let most = Some(KeyFile::MAX_OCTETS as u64);
            look.file(zone, "keys.toml", Rule::OneName, most)
        })
    }

    /// The key in force of a store of certificates that the server signed for itself.
    fn made_here(&mut self, kind: Kind) -> Seen {
        let store = Store {
            path: &["pki", kind.directory()],
            below: None,
            rule: Rule::Kept,
            pointer: self_signed::POINTER_BOUND,
            key: Some(self_signed::PEM_BOUND),
        };
        self.in_force(&store, |text| {
            let pointer = kind.pointer(text).ok()?;
            Some(pointer.serving.as_str().to_owned())
        })
    }

    /// The key that the entry `current` of `store` names, in a directory of its own name. An older
    /// key that no such entry names is not in force. `parse` gives that name, and `None` for a text
    /// that names none, as a change that did not settle leaves it.
    fn in_force(&mut self, store: &Store, parse: impl Fn(&[u8]) -> Option<String>) -> Seen {
        let Some(mut directory) = self.directory(store.path, store.rule)? else {
            return Ok(None);
        };
        let Some(text) = self.pointer(&directory, store.rule, store.pointer)? else {
            return Ok(None);
        };
        let name = Some(&text)
            .filter(|text| text.len() as u64 <= store.pointer)
            .and_then(|text| parse(text))
            .ok_or(ListedFault::File(SecretFault::Unsettled))?;
        for step in store.below.into_iter().chain([name.as_str()]) {
            let next = self.step(&directory, step, store.rule)?;
            directory = next.ok_or(ListedFault::Missing)?;
        }
        match self.file(&directory, KEY, store.rule, store.key)? {
            Some(time) => Ok(Some(time)),
            None => Err(ListedFault::Missing),
        }
    }

    /// `look` in each directory below `above`, in the order of the names: the newest time, or the
    /// first fault. An entry that is no directory is no key of this kind, and a name with a dot in
    /// front is of a write that did not end.
    fn each(
        &mut self,
        above: &OwnedFd,
        rule: Rule,
        look: impl Fn(&mut Self, &OwnedFd) -> Seen,
    ) -> Seen {
        let mut newest = None;
        for name in self.names_in(above)? {
            let below = match self.step(above, &name, rule) {
                Ok(Some(below)) => below,
                Ok(None) | Err(ListedFault::File(SecretFault::DirectoryNotADirectory)) => continue,
                Err(fault) => return Err(fault),
            };
            newest = newest.max(look(self, &below)?);
        }
        Ok(newest)
    }

    fn names_in(&mut self, directory: &OwnedFd) -> Result<Vec<String>, ListedFault> {
        self.reach(Step::ListKeys)
            .map_err(|_| ListedFault::File(SecretFault::DirectoryUnread))?;
        let failed = |_| ListedFault::File(SecretFault::DirectoryUnread);
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(directory).map_err(failed)? {
            self.in_time()?;
            self.names = self.names.checked_sub(1).ok_or(ListedFault::Unfinished)?;
            // The server makes each name of a key directory of ASCII.
            if let Ok(name) = entry.map_err(failed)?.file_name().to_str()
                && !name.starts_with('.')
            {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names)
    }

    /// The directory at `path` below the state root, or `None` where a part of it is missing.
    fn directory(&self, path: &[&str], rule: Rule) -> Result<Option<OwnedFd>, ListedFault> {
        self.in_time()?;
        let mut directory = self.files.open_root().map_err(directory_fault)?;
        for name in path {
            match self.step(&directory, name, rule)? {
                Some(below) => directory = below,
                None => return Ok(None),
            }
        }
        Ok(Some(directory))
    }

    fn step(
        &self,
        above: &OwnedFd,
        name: &str,
        rule: Rule,
    ) -> Result<Option<OwnedFd>, ListedFault> {
        self.in_time()?;
        let opened = self.files.open_directory(above, name, false);
        let Some((directory, found)) = opened.map_err(directory_fault)? else {
            return Ok(None);
        };
        if rule != Rule::Any {
            judge(&found).map_err(directory_fault)?;
        }
        Ok(Some(directory))
    }

    fn file_in(
        &self,
        directory: Option<&OwnedFd>,
        name: &str,
        rule: Rule,
        most: Option<u64>,
    ) -> Seen {
        directory.map_or(Ok(None), |directory| self.file(directory, name, rule, most))
    }

    /// The entry of the file `name`, with no open and no link followed. A file of more than `most`
    /// bytes is one that its reader refuses.
    fn file(&self, directory: &OwnedFd, name: &str, rule: Rule, most: Option<u64>) -> Seen {
        self.in_time()?;
        self.reach(Step::LookKeys)
            .map_err(|_| ListedFault::File(SecretFault::Unread))?;
        let found = match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(found) => found,
            Err(Errno::NOENT) => return Ok(None),
            Err(_) => return Err(ListedFault::File(SecretFault::Unread)),
        };
        let regular = match FileType::from_raw_mode(found.st_mode) {
            FileType::Symlink => return Err(ListedFault::File(SecretFault::Link)),
            kind => kind == FileType::RegularFile,
        };
        // The mode is a `u16` on macOS and a `u32` on Linux.
        #[allow(clippy::useless_conversion)]
        let mode = u32::from(found.st_mode);
        judged(rule, regular, found.st_uid, mode)?;
        if rule == Rule::OneName && found.st_nlink > 1 {
            return Err(ListedFault::File(SecretFault::HardLink));
        }
        let size = u64::try_from(found.st_size).unwrap_or(0);
        if size == 0 {
            return Err(ListedFault::File(SecretFault::Empty));
        }
        if most.is_some_and(|most| size > most) {
            return Err(ListedFault::File(SecretFault::TooLarge));
        }
        // Its type is narrower on some systems.
        #[allow(clippy::useless_conversion)]
        let time = i64::from(found.st_mtime);
        Ok(Some(Some(UnixSeconds::new(time))))
    }

    /// The text of the entry that names the certificate in force, of `most` bytes and one more at
    /// most. It is no secret, and the one file that a look opens. A key can stand there all the
    /// same, by a second name of it or since the look at the entry. So the open file is judged
    /// before a byte of it is read: it is a regular file with one name, by the rule of its store.
    fn pointer(
        &self,
        store: &OwnedFd,
        rule: Rule,
        most: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ListedFault> {
        const UNREAD: ListedFault = ListedFault::File(SecretFault::Unread);
        if self.file(store, POINTER, rule, None)?.is_none() {
            return Ok(None);
        }
        self.files.after(Step::LookKeys).map_err(|_| UNREAD)?;
        let opened = rustix::fs::openat(store, POINTER, READ_FLAGS, Mode::empty());
        let file = match opened {
            Ok(opened) => std::fs::File::from(opened),
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) if is_link(store, POINTER) => {
                return Err(ListedFault::File(SecretFault::Link));
            }
            Err(_) => return Err(UNREAD),
        };
        let found = file.metadata().map_err(|_| UNREAD)?;
        judged(rule, found.is_file(), found.uid(), found.mode())?;
        if found.nlink() > 1 {
            return Err(ListedFault::File(SecretFault::HardLink));
        }
        self.reach(Step::Read).map_err(|_| UNREAD)?;
        // One allocation of its final size, wiped at its drop, so no growth leaves a copy behind.
        let room = most + 1;
        let mut text = Zeroizing::new(Vec::with_capacity(usize::try_from(room).unwrap_or(0)));
        file.take(room).read_to_end(&mut text).map_err(|_| UNREAD)?;
        Ok(Some(text))
    }

    /// A point where a test holds or fails the look, or counts what it opened.
    fn reach(&self, step: Step) -> Result<(), Failed> {
        self.files.before(step)
    }

    fn in_time(&self) -> Result<(), ListedFault> {
        match Instant::now() < self.until {
            true => Ok(()),
            false => Err(ListedFault::Unfinished),
        }
    }
}

/// Whether the reader of a kind takes a file of this type, owner and mode.
fn judged(rule: Rule, regular: bool, owner: u32, mode: u32) -> Result<(), ListedFault> {
    match rule {
        Rule::Any if !regular => Err(SecretFault::NotAFile),
        Rule::Any => Ok(()),
        Rule::Kept | Rule::OneName => judge_kept(regular, owner, mode, service()),
    }
    .map_err(ListedFault::File)
}

fn directory_fault(failed: Failed) -> ListedFault {
    ListedFault::File(match failed.cause {
        Cause::Judged(fault) => fault,
        Cause::System(_) => SecretFault::DirectoryUnread,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
