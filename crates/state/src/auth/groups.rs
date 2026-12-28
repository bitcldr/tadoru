//! The groups of accounts and the rights in the part `auth`: what each account and each group
//! holds beside its role.
//!
//! A right is one row, for one account or for one group. Every write runs in one transaction with
//! its rows of the history, and every answer that names an account with its groups comes from one
//! read, so nobody sees the old role with the new groups. A role, a section or a level that this
//! build does not know refuses the whole read: a guess at a smaller right hides a fault, and a guess
//! at a larger one opens a door.
//!
//! A write that refuses changes nothing. Each of its checks comes before its first change, and an
//! error after that rolls the whole write back.

use std::collections::BTreeMap;

use dns_proto::Name;
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};
use tadoru_core::rights::{Level, Rights, Section};
use tadoru_core::{Acting, Role, UnixSeconds};

use super::in_use::ProvedBy;
use super::outside::live;
use super::second_factor::Factor;
use super::vouch::{Unproved, Vouch};
use super::{
    ACCOUNT_ID_BYTES, Account, AccountAction, AuthStore, IDENTIFIER_TRIES, allowed_name,
    read_account, write_row,
};
use crate::error::StoreError;

/// The most groups of accounts.
pub const MAX_GROUPS: usize = 256;

/// The most groups that one account is in.
pub const MAX_GROUPS_OF_ACCOUNT: usize = 64;

/// The most zones that one account or one group holds a right on.
pub const MAX_ZONES_OF_HOLDER: usize = 1000;

/// The most rights on zones of the whole server, for accounts and groups together. The list of the groups
/// and each request of an account read them under the one connection of the accounts, and the other bounds
/// alone let that read grow to a quarter of a million rows.
pub const MAX_ZONE_RIGHTS: usize = 10_000;

/// The longest text of an apex that a right names, in bytes. A name of plain letters is far below
/// it. Only a name made of escaped octets passes it, and its row of the history has no room.
const MAX_APEX_TEXT: usize = 900;

/// Why a set of rights is not one that this store keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantProblem {
    NoSuchLevel(Section, Level),
    SectionTwice(Section),
    ZoneTwice(String),
    /// How many zones the set names, past [`MAX_ZONES_OF_HOLDER`].
    TooManyZones(usize),
    /// How many bytes the text of a zone has, past what a row of the history has room for.
    LongName(usize),
}

impl std::fmt::Display for GrantProblem {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSuchLevel(section, level) => write!(
                out,
                "the section {} has no level {}",
                section.label(),
                level.label()
            ),
            Self::SectionTwice(section) => {
                write!(out, "the section {} is named twice", section.label())
            }
            Self::ZoneTwice(apex) => write!(out, "the zone {apex} is named twice"),
            Self::TooManyZones(many) => write!(
                out,
                "the rights name {many} zones, and {MAX_ZONES_OF_HOLDER} is the most"
            ),
            Self::LongName(bytes) => write!(
                out,
                "the name of a zone is {bytes} bytes as text, and {MAX_APEX_TEXT} is the most in a \
                 right"
            ),
        }
    }
}

impl std::error::Error for GrantProblem {}

/// The own rights of one account or one group: at most one level for each section and each zone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Grants {
    sections: BTreeMap<Section, Level>,
    /// By the text of the apex in its one form ([`apex_text`]).
    zones: BTreeMap<String, (Name<'static>, Level)>,
}

impl Grants {
    /// The set of these rights.
    ///
    /// # Errors
    ///
    /// [`GrantProblem`] for a level that the section does not have, a section or a zone that comes
    /// twice, in any case of its letters, and a set past its bounds.
    pub fn new(
        sections: impl IntoIterator<Item = (Section, Level)>,
        zones: impl IntoIterator<Item = (Name<'static>, Level)>,
    ) -> Result<Self, GrantProblem> {
        let mut grants = Self::default();
        for (section, level) in sections {
            if !section.levels().contains(&level) {
                return Err(GrantProblem::NoSuchLevel(section, level));
            }
            if grants.sections.insert(section, level).is_some() {
                return Err(GrantProblem::SectionTwice(section));
            }
        }
        for (apex, level) in zones {
            let text = apex_text(&apex);
            if text.len() > MAX_APEX_TEXT {
                return Err(GrantProblem::LongName(text.len()));
            }
            if grants.zones.insert(text.clone(), (apex, level)).is_some() {
                return Err(GrantProblem::ZoneTwice(text));
            }
        }
        match grants.zones.len() {
            many if many > MAX_ZONES_OF_HOLDER => Err(GrantProblem::TooManyZones(many)),
            _ => Ok(grants),
        }
    }

    /// Each zone by the text that the store has for it: in lower case and with the root dot.
    pub fn named_zones(&self) -> impl Iterator<Item = (&str, Level)> + '_ {
        let zones = self.zones.iter();
        zones.map(|(text, (_, level))| (text.as_str(), *level))
    }

    /// The rights on sections.
    pub fn sections(&self) -> impl Iterator<Item = (Section, Level)> + '_ {
        self.sections
            .iter()
            .map(|(section, level)| (*section, *level))
    }

    /// The rights on zones, by apex.
    pub fn zones(&self) -> impl Iterator<Item = (&Name<'static>, Level)> + '_ {
        self.zones.values().map(|(apex, level)| (apex, *level))
    }

    /// Add these rights to `rights`.
    fn add_to(&self, rights: &mut Rights) {
        for (section, level) in self.sections() {
            // Each pair was checked by the make of the set.
            if let Some(right) = Rights::on_section(section, level) {
                rights.add(&right);
            }
        }
        for (apex, level) in self.zones() {
            rights.add(&Rights::on_zone(apex.clone(), level));
        }
    }
}

/// The one text of an apex in the store: lower case, with the root dot, and with one spelling of
/// each escape.
fn apex_text(apex: &Name<'_>) -> String {
    apex.to_string().to_ascii_lowercase()
}

/// A group of accounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountGroup {
    /// Immutable, and never used again, as the identifier of an account.
    pub id: String,
    pub name: String,
    pub role: Role,
    pub created_at: UnixSeconds,
    pub updated_at: UnixSeconds,
}

/// An account in a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupMember {
    pub id: String,
    pub name: String,
}

/// A group with its rights and its members, from one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WholeGroup {
    pub group: AccountGroup,
    pub grants: Grants,
    /// By name.
    pub members: Vec<GroupMember>,
}

/// A group as the store has it, for a list that judges nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupLabel {
    There {
        name: String,
        role: String,
    },
    /// A member of a group that is not there, which only a damaged file holds.
    Gone {
        id: String,
    },
}

/// An account with everything that gives it a right, from one read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRights {
    pub account: Account,
    pub own: Grants,
    /// Each group that it is in, with the rights of the group.
    pub groups: Vec<(AccountGroup, Grants)>,
}

/// The account behind a request, from one read: what gives it a right, and its second factor.
#[derive(Debug)]
pub struct Behind {
    pub rights: AccountRights,
    pub factor: Factor,
    /// Whether a session of a login at a provider proved the request. The provider asks for its own second factor, so
    /// a rule that asks for one here leaves such a session out. The session counts, or there is no [`Behind`].
    pub outside: bool,
}

impl AccountRights {
    /// The sum: the role and the own rights, and the role and the rights of each group.
    pub fn rights(&self) -> Rights {
        let mut rights = Rights::of_role(self.account.role);
        self.own.add_to(&mut rights);
        for (group, grants) in &self.groups {
            rights.add(&Rights::of_role(group.role));
            grants.add_to(&mut rights);
        }
        rights
    }
}

/// Who holds a set of rights, by identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder<'a> {
    Account(&'a str),
    Group(&'a str),
}

impl<'a> Holder<'a> {
    /// The column that names it in the two tables of rights.
    const fn column(self) -> &'static str {
        match self {
            Self::Account(_) => "account",
            Self::Group(_) => "account_group",
        }
    }

    const fn id(self) -> &'a str {
        match self {
            Self::Account(id) | Self::Group(id) => id,
        }
    }

    /// The table that holds it.
    const fn table(self) -> &'static str {
        match self {
            Self::Account(_) => "accounts",
            Self::Group(_) => "account_groups",
        }
    }
}

/// What `create_account_group` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupMade {
    Applied(AccountGroup),
    NameTaken,
    /// It needs a proof of the person, and none stands. Nothing changed.
    Unproved(Unproved),
    /// There are [`MAX_GROUPS`] already.
    TooMany,
}

/// What `change_account_group` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupChanged {
    /// The group as it is now, read inside the write.
    Applied(Box<WholeGroup>),
    Missing,
    NameTaken,
    /// It needs a proof of the person, and none stands. Nothing changed.
    Unproved(Unproved),
}

/// What `add_group_member` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberAdded {
    Applied,
    /// The account was in the group, so nothing changed.
    Already,
    MissingGroup,
    MissingAccount,
    /// It needs a proof of the person, and none stands. Nothing changed.
    Unproved(Unproved),
    /// The account is in [`MAX_GROUPS_OF_ACCOUNT`] groups already.
    TooMany,
    /// The role or the rights of the group do not read in this build. Each request of a member would be
    /// refused for that, so nobody comes in. A member can still go.
    Unread,
}

/// What `set_own_rights` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RightsSet {
    /// The set is the new one, and so many rights came, went or changed their level.
    Applied {
        changed: usize,
    },
    Missing,
    /// The set is not the one that the caller judged, so somebody else changed it first.
    Moved,
    /// The server would hold more than [`MAX_ZONE_RIGHTS`] rights on zones.
    TooMany,
    /// Nobody who can do it stands behind it. Nothing changed.
    Unproved(Unproved),
}

impl AuthStore {
    /// Make a group with no member and no right.
    ///
    /// # Errors
    ///
    /// [`StoreError::Refused`] for a name that breaks the rule of the names of accounts, and the
    /// errors of the store.
    pub fn create_account_group(
        &self,
        name: &str,
        role: Role,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<GroupMade, StoreError> {
        self.create_group_as(name, role, vouch, by, now, || {
            tadoru_core::Secret::generate(ACCOUNT_ID_BYTES)
                .expose()
                .to_string()
        })
    }

    /// [`AuthStore::create_account_group`], with the maker of the identifiers.
    fn create_group_as(
        &self,
        name: &str,
        role: Role,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
        mut next: impl FnMut() -> String,
    ) -> Result<GroupMade, StoreError> {
        allowed_name(name)?;
        let ids: Vec<String> = (0..IDENTIFIER_TRIES).map(|_| next()).collect();
        self.write_proved(
            |transaction| {
                if let Err(unproved) = vouch.stands(transaction, role == Role::Admin)? {
                    return Ok(GroupMade::Unproved(unproved));
                }
                let groups = count(transaction, "SELECT count(*) FROM account_groups", [])?;
                if groups >= MAX_GROUPS {
                    return Ok(GroupMade::TooMany);
                }
                if named(transaction, name)?.is_some() {
                    return Ok(GroupMade::NameTaken);
                }
                let Some(id) = unused(transaction, &ids)? else {
                    return Err(StoreError::failed(
                        "making a group",
                        &"every identifier this tried was already taken, which means the random \
                          source is broken",
                    ));
                };
                transaction
                    .execute(
                        "INSERT INTO account_groups (id, name, role, created_at, updated_at)
                         VALUES (?1, ?2, ?3, ?4, ?4)",
                        params![id, name, role.label(), now.value()],
                    )
                    .map_err(|error| StoreError::failed("making a group", &error))?;
                let subject = (id.as_str(), name);
                write_row(
                    transaction,
                    now,
                    by,
                    AccountAction::GroupCreate.label(),
                    subject,
                    Some(role.label()),
                )?;
                Ok(GroupMade::Applied(AccountGroup {
                    id: id.clone(),
                    name: name.to_string(),
                    role,
                    created_at: now,
                    updated_at: now,
                }))
            },
            |made| matches!(made, GroupMade::Applied(_)),
            |_| false,
        )
    }

    /// Give a group another name, another role, or both. What is left out stays.
    ///
    /// # Errors
    ///
    /// Those of [`AuthStore::create_account_group`].
    pub fn change_account_group(
        &self,
        id: &str,
        name: Option<&str>,
        role: Option<Role>,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<GroupChanged, StoreError> {
        if let Some(name) = name {
            allowed_name(name)?;
        }
        self.write_proved(
            |transaction| group_changed(transaction, id, (name, role), vouch, by, now),
            |changed| matches!(changed, GroupChanged::Applied(_)),
            |_| false,
        )
    }

    /// Delete a group with its rights and its members. `false` is a group that is not there. It reads
    /// no role and no right of the group, so a group that does not read can go.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn remove_account_group(
        &self,
        id: &str,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<Result<bool, Unproved>, StoreError> {
        self.write_proved(
            |transaction| {
                if let Err(unproved) = vouch.stands(transaction, false)? {
                    return Ok(Err(unproved));
                }
                let Some(name) = name_of(transaction, Holder::Group(id))? else {
                    return Ok(Ok(false));
                };
                let members = count(
                    transaction,
                    // Those of a login provider too, live or not, and each account once.
                    &format!(
                        "SELECT count(*) FROM ({}) WHERE account_group = ?1",
                        live::held_groups("main")
                    ),
                    [id],
                )?;
                let rights = count(
                    transaction,
                    "SELECT (SELECT count(*) FROM section_rights WHERE account_group = ?1)
                          + (SELECT count(*) FROM zone_rights WHERE account_group = ?1)",
                    [id],
                )?;
                transaction
                    .execute("DELETE FROM account_groups WHERE id = ?1", params![id])
                    .map_err(|error| StoreError::failed("deleting a group", &error))?;
                let detail = format!("members: {members}, rights: {rights}");
                write_row(
                    transaction,
                    now,
                    by,
                    AccountAction::GroupDelete.label(),
                    (id, &name),
                    Some(&detail),
                )?;
                Ok(Ok(true))
            },
            |gone| *gone == Ok(true),
            |_| false,
        )
    }

    /// Put an account into a group.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn add_group_member(
        &self,
        group: &str,
        account: &str,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<MemberAdded, StoreError> {
        self.write_proved(
            |transaction| member_added(transaction, group, account, vouch, by, now),
            // An account that is in the group already is no refusal.
            |added| matches!(added, MemberAdded::Applied | MemberAdded::Already),
            |_| false,
        )
    }

    /// Take an account out of a group. `false` is an account that is not in it.
    ///
    /// # Errors
    ///
    /// The errors of the store.
    pub fn remove_group_member(
        &self,
        group: &str,
        account: &str,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<Result<bool, Unproved>, StoreError> {
        self.write_proved(
            |transaction| {
                if let Err(unproved) = vouch.stands(transaction, false)? {
                    return Ok(Err(unproved));
                }
                let names = (
                    name_of(transaction, Holder::Group(group))?,
                    name_of(transaction, Holder::Account(account))?,
                );
                let (Some(group_name), Some(account_name)) = names else {
                    return Ok(Ok(false));
                };
                let gone = transaction
                    .execute(
                        "DELETE FROM group_members WHERE account_group = ?1 AND account = ?2",
                        params![group, account],
                    )
                    .map_err(|error| StoreError::failed("removing a member", &error))?;
                if gone == 0 {
                    return Ok(Ok(false));
                }
                write_row(
                    transaction,
                    now,
                    by,
                    AccountAction::MemberRemove.label(),
                    (account, &account_name),
                    Some(&format!("{group} {group_name}")),
                )?;
                Ok(Ok(true))
            },
            |gone| *gone == Ok(true),
            |_| false,
        )
    }

    /// Make the own rights of `holder` the set `new`, where they still are `expected`, the set that
    /// the caller judged. Each right that came, went or changed its level gets a row of the history.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unreadable`] where the rights there do not read, and the errors of the store.
    pub fn set_own_rights(
        &self,
        holder: Holder<'_>,
        new: &Grants,
        expected: &Grants,
        vouch: Vouch<'_>,
        by: &Acting,
        now: UnixSeconds,
    ) -> Result<RightsSet, StoreError> {
        self.write_proved(
            |transaction| match vouch.stands(transaction, false)? {
                Ok(()) => rights_set(transaction, holder, new, expected, by, now),
                Err(unproved) => Ok(RightsSet::Unproved(unproved)),
            },
            |set| matches!(set, RightsSet::Applied { .. }),
            |_| false,
        )
    }

    /// The own rights of `holder` alone, so a group that does not read stops no change of another one.
    /// `None` is a holder that is not there.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unreadable`] where the rights of this holder do not read.
    pub fn own_rights(&self, holder: Holder<'_>) -> Result<Option<Grants>, StoreError> {
        let connection = self.locked();
        let snapshot = snapshot(&connection)?;
        match name_of(&snapshot, holder)? {
            Some(_) => grants_of(&snapshot, holder).map(Some),
            None => Ok(None),
        }
    }

    /// An account with everything that gives it a right at `now`, in one read. `None` is an account that is
    /// not there. A group of a login provider is in it only while the last login there counts.
    ///
    /// # Errors
    ///
    /// [`StoreError::Unreadable`] for a role, a section, a level or a zone that this build does not
    /// know, of the account or of a group that it is in, and for a set past its bounds. Then nothing
    /// of the rest is given.
    pub fn account_rights(
        &self,
        id: &str,
        now: UnixSeconds,
    ) -> Result<Option<AccountRights>, StoreError> {
        self.account_rights_with(id, now, || {})
    }

    /// The rights and the second factor of the account `id` for a request that `proved` proves. It reads the
    /// credential again in the same read, so `None` is also a credential that is gone, a session whose cookie got
    /// a new secret, a token that waits for a login of its person, and an account that is off. So a session that was read before does not act where the account
    /// went off and on again in between. A token only rested, so it does.
    ///
    /// # Errors
    ///
    /// Those of [`AuthStore::account_rights`]. A second factor that does not read is none: [`Factor::Unread`] has
    /// it, because not every caller needs the factor.
    pub fn rights_behind(
        &self,
        id: &str,
        proved: &ProvedBy,
        now: UnixSeconds,
    ) -> Result<Option<Behind>, StoreError> {
        self.rights_behind_with(id, proved, now, || {})
    }

    /// [`AuthStore::rights_behind`], with a call between the read of the rights and that of the factor.
    pub(super) fn rights_behind_with(
        &self,
        id: &str,
        proved: &ProvedBy,
        now: UnixSeconds,
        between: impl FnOnce(),
    ) -> Result<Option<Behind>, StoreError> {
        let connection = self.locked();
        let snapshot = snapshot(&connection)?;
        if !proved.stands(&snapshot, id, now)? {
            return Ok(None);
        }
        let Some(rights) = rights_in(&snapshot, id, now, || {})? else {
            return Ok(None);
        };
        between();
        let factor = Factor::of(&snapshot, id);
        let outside = proved.is_outside(&snapshot)?;
        Ok(Some(Behind {
            rights,
            factor,
            outside,
        }))
    }

    /// [`AuthStore::account_rights`], with a call between the read of the account and the rest.
    fn account_rights_with(
        &self,
        id: &str,
        now: UnixSeconds,
        between: impl FnOnce(),
    ) -> Result<Option<AccountRights>, StoreError> {
        let connection = self.locked();
        let snapshot = snapshot(&connection)?;
        rights_in(&snapshot, id, now, between)
    }

    /// Every account by name, each with the names of its groups, in one read. It judges no group, so a list
    /// on the host shows a group whose role this build does not know, and a member of a group that is not
    /// there. An account past [`MAX_GROUPS_OF_ACCOUNT`] has one more than that, and the list says so.
    ///
    /// # Errors
    ///
    /// The errors of the store, and those of a role of an account.
    pub fn accounts_with_groups(&self) -> Result<Vec<(Account, Vec<GroupLabel>)>, StoreError> {
        let connection = self.locked();
        let snapshot = snapshot(&connection)?;
        let failed = |error| StoreError::failed("reading the groups of the accounts", &error);
        let mut statement = snapshot
            .prepare(&format!(
                "SELECT group_members.account_group, account_groups.name, account_groups.role
                 FROM group_members
                 LEFT JOIN account_groups ON account_groups.id = group_members.account_group
                 WHERE group_members.account = ?1 ORDER BY account_groups.name LIMIT {}",
                MAX_GROUPS_OF_ACCOUNT + 1
            ))
            .map_err(failed)?;
        // The text as it is: a damaged file can hold octets that are no text.
        let text = |value: rusqlite::types::ValueRef<'_>| match value {
            rusqlite::types::ValueRef::Text(octets) => {
                Some(String::from_utf8_lossy(octets).into_owned())
            }
            _ => None,
        };
        let accounts = super::every_account(&snapshot)?;
        accounts
            .into_iter()
            .map(|account| {
                let groups = statement
                    .query_map(params![account.id], |row| {
                        let id = text(row.get_ref(0)?).unwrap_or_default();
                        let named = text(row.get_ref(1)?).zip(text(row.get_ref(2)?));
                        Ok(match named {
                            Some((name, role)) => GroupLabel::There { name, role },
                            None => GroupLabel::Gone { id },
                        })
                    })
                    .and_then(Iterator::collect)
                    .map_err(failed)?;
                Ok((account, groups))
            })
            .collect()
    }

    /// Every group by name, each with its rights and its members, in one read.
    ///
    /// # Errors
    ///
    /// Those of [`AuthStore::account_rights`].
    pub fn account_groups(&self) -> Result<Vec<WholeGroup>, StoreError> {
        let connection = self.locked();
        let snapshot = snapshot(&connection)?;
        let groups = groups_where(&snapshot, "", [])?;
        if groups.len() > MAX_GROUPS {
            return Err(StoreError::unreadable(
                "account_groups",
                "all",
                format!("more than {MAX_GROUPS} groups"),
            ));
        }
        groups
            .into_iter()
            .map(|group| whole(&snapshot, group))
            .collect()
    }
}

/// `group` with its rights and its members.
fn whole(connection: &Connection, group: AccountGroup) -> Result<WholeGroup, StoreError> {
    let failed = |error| StoreError::failed("reading the members of a group", &error);
    let members = connection
        .prepare(
            "SELECT accounts.id, accounts.name FROM group_members
             JOIN accounts ON accounts.id = group_members.account
             WHERE group_members.account_group = ?1 ORDER BY accounts.name",
        )
        .map_err(failed)?
        .query_map(params![group.id], |row| {
            Ok(GroupMember {
                id: row.get(0)?,
                name: row.get(1)?,
            })
        })
        .map_err(failed)?
        .collect::<Result<_, _>>()
        .map_err(failed)?;
    Ok(WholeGroup {
        grants: grants_of(connection, Holder::Group(&group.id))?,
        members,
        group,
    })
}

/// [`AuthStore::account_rights`] on `connection`, which holds one transaction, so the reads are of one
/// moment. `now` says which logins from outside still count. `between` runs after the read of the account.
pub(super) fn rights_in(
    connection: &Connection,
    id: &str,
    now: UnixSeconds,
    between: impl FnOnce(),
) -> Result<Option<AccountRights>, StoreError> {
    let account = connection
        .query_row(
            "SELECT id, name, role, display, verifier, created_at, updated_at, disabled_at, mark
             FROM accounts WHERE id = ?1",
            params![id],
            read_account,
        )
        .optional()
        .map_err(|error| StoreError::failed("reading an account", &error))?
        .transpose()?;
    between();
    let Some(account) = account else {
        return Ok(None);
    };
    let refused = |problem| Err(StoreError::unreadable("group_members", id, problem));
    // Those of an old link too, so a provider that comes on again never brings an account past the bound.
    let held = groups_held(connection, id, None)?;
    if held > MAX_GROUPS_OF_ACCOUNT {
        return refused(format!(
            "{held} groups with those of each link to a login provider, and {MAX_GROUPS_OF_ACCOUNT} is the most for \
             an account. Remove a link that is not in use any more, or take the account out of a group"
        ));
    }
    let counted = live::live_groups();
    let groups = groups_where(
        connection,
        &format!("WHERE id IN ({counted})"),
        params![id, now.value()],
    )?;
    let memberships = count(
        connection,
        &format!("SELECT count(*) FROM ({counted})"),
        params![id, now.value()],
    )?;
    // The foreign keys hold this for each write. A damaged file can still hold a member of a group
    // that is not there, and an answer without that group is a part of the rights.
    if memberships != groups.len() {
        return refused(String::from("a member of a group that is not there"));
    }
    Ok(Some(AccountRights {
        own: grants_of(connection, Holder::Account(id))?,
        groups: groups
            .into_iter()
            .map(|group| {
                let grants = grants_of(connection, Holder::Group(&group.id))?;
                Ok((group, grants))
            })
            .collect::<Result<_, StoreError>>()?,
        account,
    }))
}

/// One read of the store: everything that it answers is from one moment. It ends with a rollback,
/// which changes nothing.
pub(super) fn snapshot(connection: &Connection) -> Result<Transaction<'_>, StoreError> {
    connection
        .unchecked_transaction()
        .map_err(|error| StoreError::failed("reading the rights", &error))
}

/// How many groups the account `id` has besides the group `besides`, by hand or from outside, live or not. The bound
/// of an account counts these, at each write and at each read.
pub(super) fn groups_held(
    connection: &Connection,
    id: &str,
    besides: Option<&str>,
) -> Result<usize, StoreError> {
    let query = format!(
        "SELECT count(*) FROM ({}) WHERE account = ?1 AND account_group IS NOT ?2",
        live::held_groups("main")
    );
    count(connection, &query, params![id, besides])
}

/// The number that `query` counts for `values`.
fn count(
    connection: &Connection,
    query: &str,
    values: impl rusqlite::Params,
) -> Result<usize, StoreError> {
    connection
        .query_row(query, values, |row| row.get(0))
        .map_err(|error| StoreError::failed("counting the groups and the rights", &error))
}

/// The identifier of the group with this name.
fn named(connection: &Connection, name: &str) -> Result<Option<String>, StoreError> {
    connection
        .query_row(
            "SELECT id FROM account_groups WHERE name = ?1",
            params![name],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::failed("looking for a group", &error))
}

/// The first of `ids` that no group has or had. A deleted group leaves its rows in the history, and
/// a request that still names it must not reach another group.
fn unused<'a>(
    connection: &Connection,
    ids: &'a [String],
) -> Result<Option<&'a String>, StoreError> {
    for id in ids {
        let taken = count(
            connection,
            "SELECT (SELECT count(*) FROM account_groups WHERE id = ?1)
                  + (SELECT count(*) FROM account_changes WHERE account = ?1)",
            [id],
        )?;
        if taken == 0 {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// The name of an account or a group, with no read of its role. `None` is one that is not there.
pub(super) fn name_of(
    connection: &Connection,
    holder: Holder<'_>,
) -> Result<Option<String>, StoreError> {
    connection
        .query_row(
            &format!("SELECT name FROM {} WHERE id = ?1", holder.table()),
            params![holder.id()],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| StoreError::failed("looking for an account or a group", &error))
}

/// The groups that `filter` picks, by name, and at most one past [`MAX_GROUPS`], so a caller sees that
/// a file passes the bound with no read of the rest. `filter` is text of this file.
fn groups_where(
    connection: &Connection,
    filter: &str,
    values: impl rusqlite::Params,
) -> Result<Vec<AccountGroup>, StoreError> {
    let failed = |error| StoreError::failed("reading the groups", &error);
    let mut statement = connection
        .prepare(&format!(
            "SELECT id, name, role, created_at, updated_at FROM account_groups {filter}
             ORDER BY name LIMIT {}",
            MAX_GROUPS + 1
        ))
        .map_err(failed)?;
    let rows = statement
        .query_map(values, |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                UnixSeconds::new(row.get(3)?),
                UnixSeconds::new(row.get(4)?),
            ))
        })
        .map_err(failed)?;
    rows.map(|row| {
        let (id, name, label, created_at, updated_at) = row.map_err(failed)?;
        let Some(role) = Role::from_label(&label) else {
            return Err(StoreError::unreadable(
                "account_groups",
                id,
                format!("a role this build does not know: {label}"),
            ));
        };
        Ok(AccountGroup {
            id,
            name,
            role,
            created_at,
            updated_at,
        })
    })
    .collect()
}

/// The own rights of `holder`. Anything that this build would not write refuses the whole set.
fn grants_of(connection: &Connection, holder: Holder<'_>) -> Result<Grants, StoreError> {
    let sections = levels_of(connection, "section_rights", "section", holder)?
        .into_iter()
        .map(|(label, level)| {
            let section = Section::from_label(&label).ok_or_else(|| {
                StoreError::unreadable(
                    "section_rights",
                    holder.id(),
                    format!("a section this build does not know: {label}"),
                )
            })?;
            Ok((section, level))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let zones = levels_of(connection, "zone_rights", "apex", holder)?
        .into_iter()
        .map(|(text, level)| {
            // A second spelling of one name is a second row for one zone, and only one of them is
            // found by a change.
            let apex = Name::from_text(&text)
                .filter(|apex| apex_text(apex) == text)
                .ok_or_else(|| {
                    StoreError::unreadable(
                        "zone_rights",
                        holder.id(),
                        format!("a zone that is not in the form this store writes: {text}"),
                    )
                })?;
            Ok((apex, level))
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    Grants::new(sections, zones).map_err(|problem| {
        let table = match problem {
            GrantProblem::NoSuchLevel(..) | GrantProblem::SectionTwice(_) => "section_rights",
            GrantProblem::ZoneTwice(_)
            | GrantProblem::TooManyZones(_)
            | GrantProblem::LongName(_) => "zone_rights",
        };
        StoreError::unreadable(table, holder.id(), problem.to_string())
    })
}

/// The rows of `holder` in one of the two tables of rights: what each names, and its level.
fn levels_of(
    connection: &Connection,
    table: &'static str,
    key: &str,
    holder: Holder<'_>,
) -> Result<Vec<(String, Level)>, StoreError> {
    let failed = |error| StoreError::failed("reading the rights", &error);
    let mut statement = connection
        .prepare(&format!(
            "SELECT {key}, level, account IS NOT NULL AND account_group IS NOT NULL
             FROM {table} WHERE {} = ?1",
            holder.column()
        ))
        .map_err(failed)?;
    let rows = statement
        .query_map(params![holder.id()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, bool>(2)?,
            ))
        })
        .map_err(failed)?;
    rows.map(|row| {
        let (key, label, both) = row.map_err(failed)?;
        // The table refuses such a row, and a damaged file can hold it. It gives one right twice.
        if both {
            return Err(StoreError::unreadable(
                table,
                holder.id(),
                format!("a right of an account and of a group in one row: {key}"),
            ));
        }
        let level = Level::from_label(&label).ok_or_else(|| {
            StoreError::unreadable(
                table,
                holder.id(),
                format!("a level this build does not know: {label}"),
            )
        })?;
        Ok((key, level))
    })
    .collect()
}

/// The change of [`AuthStore::change_account_group`], inside its write.
fn group_changed(
    transaction: &Transaction<'_>,
    id: &str,
    (name, role): (Option<&str>, Option<Role>),
    vouch: Vouch<'_>,
    by: &Acting,
    now: UnixSeconds,
) -> Result<GroupChanged, StoreError> {
    let there = groups_where(transaction, "WHERE id = ?1", [id])?.pop();
    // A group with no member too: an account that comes in later is an administrator then.
    let raised = role == Some(Role::Admin)
        && there
            .as_ref()
            .is_some_and(|group| group.role != Role::Admin);
    if let Err(unproved) = vouch.stands(transaction, raised)? {
        return Ok(GroupChanged::Unproved(unproved));
    }
    let Some(mut group) = there else {
        return Ok(GroupChanged::Missing);
    };
    if let Some(name) = name
        && named(transaction, name)?.is_some_and(|other| other != id)
    {
        return Ok(GroupChanged::NameTaken);
    }
    let was = group.clone();
    if let Some(name) = name {
        group.name = name.to_string();
    }
    if let Some(role) = role {
        group.role = role;
    }
    if group == was {
        return Ok(GroupChanged::Applied(Box::new(whole(transaction, group)?)));
    }
    group.updated_at = now;
    transaction
        .execute(
            "UPDATE account_groups SET name = ?2, role = ?3, updated_at = ?4 WHERE id = ?1",
            params![id, group.name, group.role.label(), now.value()],
        )
        .map_err(|error| StoreError::failed("changing a group", &error))?;
    // Each row has the name of before, as the row of a renamed account has.
    let subject = (id, was.name.as_str());
    if group.role != was.role {
        let detail = format!("{} -> {}", was.role.label(), group.role.label());
        write_row(
            transaction,
            now,
            by,
            AccountAction::GroupRole.label(),
            subject,
            Some(&detail),
        )?;
    }
    if group.name != was.name {
        write_row(
            transaction,
            now,
            by,
            AccountAction::GroupRename.label(),
            subject,
            Some(&group.name),
        )?;
    }
    Ok(GroupChanged::Applied(Box::new(whole(transaction, group)?)))
}

/// Whether the group `id` makes its members administrators. A role that this build does not know counts as one,
/// so damage asks for the proof.
pub(super) fn gives_admin(connection: &Connection, id: &str) -> Result<bool, StoreError> {
    admin_among(connection, "id = ?1", id)
}

/// Whether a group of the account `id` makes it an administrator, by the rule of [`gives_admin`]. A group of a login
/// provider counts here also while the login does not, because the next login makes it count.
pub(super) fn one_gives_admin(connection: &Connection, id: &str) -> Result<bool, StoreError> {
    admin_among(
        connection,
        &format!(
            "id IN (SELECT account_group FROM ({}) WHERE account = ?1)",
            live::held_groups("main")
        ),
        id,
    )
}

/// Whether one of the groups that `which` finds for `id` has a role that is `admin`, or none that reads.
fn admin_among(connection: &Connection, which: &str, id: &str) -> Result<bool, StoreError> {
    let failed = |error| StoreError::failed("reading the roles of the groups", &error);
    let mut statement = connection
        .prepare(&format!("SELECT role FROM account_groups WHERE {which}"))
        .map_err(failed)?;
    let mut rows = statement.query(params![id]).map_err(failed)?;
    while let Some(row) = rows.next().map_err(failed)? {
        let role = row.get_ref(0).map_err(failed)?.as_str().ok();
        if role
            .and_then(Role::from_label)
            .is_none_or(|role| role == Role::Admin)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The change of [`AuthStore::add_group_member`], inside its write.
fn member_added(
    transaction: &Transaction<'_>,
    group: &str,
    account: &str,
    vouch: Vouch<'_>,
    by: &Acting,
    now: UnixSeconds,
) -> Result<MemberAdded, StoreError> {
    let group_name = name_of(transaction, Holder::Group(group))?;
    let account_name = name_of(transaction, Holder::Account(account))?;
    let there: bool = transaction
        .query_row(
            "SELECT EXISTS (SELECT 1 FROM group_members WHERE account_group = ?1 AND account = ?2)",
            params![group, account],
            |row| row.get(0),
        )
        .map_err(|error| StoreError::failed("looking for a member", &error))?;
    // One that is not there needs no proof, so the answer says which of the two it is.
    let both = group_name.is_some() && account_name.is_some();
    let admin = both && !there && gives_admin(transaction, group)?;
    if let Err(unproved) = vouch.stands(transaction, admin)? {
        return Ok(MemberAdded::Unproved(unproved));
    }
    let Some(group_name) = group_name else {
        return Ok(MemberAdded::MissingGroup);
    };
    let Some(account_name) = account_name else {
        return Ok(MemberAdded::MissingAccount);
    };
    // Before the bound, so the same request at the bound is no refusal.
    if there {
        return Ok(MemberAdded::Already);
    }
    if groups_held(transaction, account, Some(group))? >= MAX_GROUPS_OF_ACCOUNT {
        return Ok(MemberAdded::TooMany);
    }
    // The account reads its rights with each request, and a group that does not read refuses them all.
    let read = groups_where(transaction, "WHERE id = ?1", [group])
        .and_then(|_| grants_of(transaction, Holder::Group(group)));
    match read {
        Ok(_) => {}
        Err(StoreError::Unreadable { .. }) => return Ok(MemberAdded::Unread),
        Err(error) => return Err(error),
    }
    transaction
        .execute(
            "INSERT INTO group_members (account_group, account) VALUES (?1, ?2)",
            params![group, account],
        )
        .map_err(|error| StoreError::failed("adding a member", &error))?;
    write_row(
        transaction,
        now,
        by,
        AccountAction::MemberAdd.label(),
        (account, &account_name),
        Some(&format!("{group} {group_name}")),
    )?;
    Ok(MemberAdded::Applied)
}

/// The change of [`AuthStore::set_own_rights`], inside its write.
fn rights_set(
    transaction: &Transaction<'_>,
    holder: Holder<'_>,
    new: &Grants,
    expected: &Grants,
    by: &Acting,
    now: UnixSeconds,
) -> Result<RightsSet, StoreError> {
    let Some(name) = name_of(transaction, holder)? else {
        return Ok(RightsSet::Missing);
    };
    // An account and a group can have one name, so the word of the row says which of them it is.
    let action = match holder {
        Holder::Account(_) => AccountAction::Right.label(),
        Holder::Group(_) => AccountAction::GroupRight.label(),
    };
    let old = grants_of(transaction, holder)?;
    if old != *expected {
        return Ok(RightsSet::Moved);
    }
    // Only a set that grows is refused, so a server past the bound can come back below it.
    if new.zones.len() > old.zones.len() {
        let all = count(transaction, "SELECT count(*) FROM zone_rights", [])?;
        if all.saturating_sub(old.zones.len()) + new.zones.len() > MAX_ZONE_RIGHTS {
            return Ok(RightsSet::TooMany);
        }
    }
    let sections = |grants: &Grants| -> BTreeMap<String, Level> {
        grants
            .sections()
            .map(|(section, level)| (section.label().to_string(), level))
            .collect()
    };
    let zones = |grants: &Grants| -> BTreeMap<String, Level> {
        grants
            .zones
            .iter()
            .map(|(text, (_, level))| (text.clone(), *level))
            .collect()
    };
    let mut changed = 0;
    for (table, key, thing, old, new) in [
        (
            "section_rights",
            "section",
            "section",
            sections(&old),
            sections(new),
        ),
        ("zone_rights", "apex", "zone", zones(&old), zones(new)),
    ] {
        for (name_of_right, was, is) in differences(&old, &new) {
            right_changed(transaction, (table, key), holder, &name_of_right, is)?;
            let word = |level: Option<Level>| level.map_or("none", Level::label);
            let detail = format!("{thing} {name_of_right}: {} -> {}", word(was), word(is));
            let subject = (holder.id(), name.as_str());
            write_row(transaction, now, by, action, subject, Some(&detail))?;
            changed += 1;
        }
    }
    Ok(RightsSet::Applied { changed })
}

/// Each right whose level is not the same in the two sets, with both levels.
fn differences(
    old: &BTreeMap<String, Level>,
    new: &BTreeMap<String, Level>,
) -> Vec<(String, Option<Level>, Option<Level>)> {
    let names: std::collections::BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    names
        .into_iter()
        .map(|name| (name.clone(), old.get(name).copied(), new.get(name).copied()))
        .filter(|(_, was, is)| was != is)
        .collect()
}

/// Make the one row of `holder` for `name` hold `level`, or none.
fn right_changed(
    transaction: &Transaction<'_>,
    (table, key): (&str, &str),
    holder: Holder<'_>,
    name: &str,
    level: Option<Level>,
) -> Result<(), StoreError> {
    let failed = |error| StoreError::failed("changing a right", &error);
    let column = holder.column();
    transaction
        .execute(
            &format!("DELETE FROM {table} WHERE {column} = ?1 AND {key} = ?2"),
            params![holder.id(), name],
        )
        .map_err(failed)?;
    if let Some(level) = level {
        transaction
            .execute(
                &format!("INSERT INTO {table} ({column}, {key}, level) VALUES (?1, ?2, ?3)"),
                params![holder.id(), name, level.label()],
            )
            .map_err(failed)?;
    }
    Ok(())
}

/// What the groups and the rights in the database `schema` of `connection` hold that no write of this
/// store makes, or `None`: a row whose account or group is not there, a count past its bound, or a
/// name that breaks the rule. For a copy, whose source comes from outside or is damaged. A group with such a name could not go, because its row of the history
/// refuses the name. `schema` is a plain name that the caller names, never a text of a file.
pub(crate) fn not_of_this_store(
    connection: &Connection,
    schema: &str,
) -> rusqlite::Result<Option<String>> {
    for table in ["group_members", "section_rights", "zone_rights"] {
        let orphan = connection
            .query_row(
                &format!("PRAGMA \"{schema}\".foreign_key_check({table})"),
                [],
                |_| Ok(()),
            )
            .optional()?;
        if orphan.is_some() {
            return Ok(Some(format!(
                "a row of {table} names an account or a group that is not there"
            )));
        }
    }
    for (what, bound, query) in [
        (
            "groups",
            MAX_GROUPS,
            format!("SELECT count(*) FROM \"{schema}\".account_groups"),
        ),
        (
            "groups of one account",
            MAX_GROUPS_OF_ACCOUNT,
            format!(
                "SELECT coalesce(max(held), 0) FROM (SELECT count(*) AS held
                 FROM \"{schema}\".group_members GROUP BY account)"
            ),
        ),
        (
            "zones in the rights of one holder",
            MAX_ZONES_OF_HOLDER,
            format!(
                "SELECT coalesce(max(held), 0) FROM (SELECT count(*) AS held
                 FROM \"{schema}\".zone_rights GROUP BY account, account_group)"
            ),
        ),
        (
            "rights on zones",
            MAX_ZONE_RIGHTS,
            format!("SELECT count(*) FROM \"{schema}\".zone_rights"),
        ),
    ] {
        let held: usize = connection.query_row(&query, [], |row| row.get(0))?;
        if held > bound {
            return Ok(Some(format!(
                "it holds {held} {what}, and {bound} is the most"
            )));
        }
    }
    let mut statement =
        connection.prepare(&format!("SELECT name FROM \"{schema}\".account_groups"))?;
    let mut names = statement.query_map([], |row| row.get::<_, String>(0))?;
    names
        .find_map(|name| match name {
            Ok(name) => tadoru_core::check_name(&name).err().map(|_| {
                Ok(String::from(
                    "the name of a group breaks the rule of the names",
                ))
            }),
            Err(error) => Some(Err(error)),
        })
        .transpose()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
