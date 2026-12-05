//! The row that the query path records: what it knows of one answered query, with the two privacy
//! settings applied to it.
//!
//! A caller fills a [`QueryFacts`] and gives it to [`QueryRow::new`] with the [`Privacy`] that the
//! query read. The fields of the row are private to this crate, so a row that holds a name with
//! `store_names` off cannot be made outside it.
//!
//! Each fact that a switch covers sits in the group of that switch: [`NameFacts`] for
//! `store_names`, [`ClientFacts`] for `store_clients`. A group whose switch is off is `None`, and
//! its facts are never formatted or copied. So the rule of which switch covers which column is the
//! shape of these two structs, and is written once: the writer, which applies the switches again at
//! the moment of the write, drops a whole group and names no field.
//!
//! What this holds is that no row written while a switch is off holds a fact that the switch covers.
//! A row written before the switch went off keeps its facts, and a read, a backup and the folded
//! lists show them, until a redaction clears the column.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use dns_proto::{InfoCode, Name, Rcode, RecordType};
use tadoru_core::{ClientName, Destination, GroupName, Transport, UnixMillis, Validation};

use crate::{
    BlockOrigin, Kind, MAX_CHAIN_TEXT, MAX_NAME_TEXT, MAX_PATH_TEXT, MAX_ROW_CODES, MAX_ROW_TEXT,
    MAX_RULE_TEXT, OneIn, PolicyState, Privacy, Source, cut,
};

/// What the query path knows of one answered query, before the privacy settings.
///
/// Plain input with public fields: a caller fills what it knows over [`QueryFacts::new`]. It
/// reaches the store only through [`QueryRow::new`], which applies the settings. Its `Debug` shows
/// whether each fact that a switch covers is there, and never the fact.
///
/// The time is a [`UnixMillis`], so a count of seconds or a bare number does not stand in for it:
///
/// ```compile_fail,E0308
/// use query_log::{QueryFacts, Source};
///
/// let _ = QueryFacts::new(1_000, None, dns_proto::Rcode::NOERROR, Source::Cache);
/// ```
///
/// ```compile_fail,E0308
/// use query_log::{QueryFacts, Source};
/// use tadoru_core::UnixSeconds;
///
/// let _ = QueryFacts::new(UnixSeconds::new(1), None, dns_proto::Rcode::NOERROR, Source::Cache);
/// ```
///
/// The same call with the milliseconds builds:
///
/// ```
/// use query_log::{QueryFacts, Source};
/// use tadoru_core::UnixMillis;
///
/// let _ = QueryFacts::new(UnixMillis::new(1_000), None, dns_proto::Rcode::NOERROR, Source::Cache);
/// ```
#[derive(Clone)]
pub struct QueryFacts<'a> {
    /// When the query arrived, in milliseconds since the Unix epoch.
    pub at: UnixMillis,
    /// The address of the client. Under `store_clients`.
    pub client: Option<IpAddr>,
    /// What `clients.toml` calls the client. Under `store_clients`.
    pub client_name: Option<ClientName>,
    /// The group whose policy the client ran under. Under `store_clients`, because a group of one
    /// machine is that machine's name.
    pub client_group: Option<GroupName>,
    /// The peer that relayed the query, where a header named the client. Under `store_clients`.
    pub via: Option<IpAddr>,
    /// The name of the question, or the zone of an update. Under `store_names`.
    pub name: Option<Name<'a>>,
    /// The type of the question. `None` for a query with no question, which the column holds as 0.
    pub qtype: Option<RecordType>,
    pub rcode: Rcode,
    pub answers: u32,
    /// How long the client waited.
    pub elapsed: Duration,
    pub source: Source,
    /// The server whose reply the answer came from. Under `store_names`, because the servers of a
    /// `[[forward]]` name the suffix that the name is under.
    pub upstream: Option<Destination>,
    /// The state that the chain of trust judged.
    pub dnssec: Option<Validation>,
    pub policy: PolicyState,
    /// The group whose policy blocked the query. Under `store_clients`.
    pub block_group: Option<GroupName>,
    pub block_origin: Option<BlockOrigin>,
    /// The source that holds the rule that blocked the query.
    pub block_list: Option<String>,
    /// The rule that blocked the query. Under `store_names`: a rule is a name.
    pub block_rule: Option<String>,
    /// The name of the answer that the rule matched. Under `store_names`.
    pub block_name: Option<String>,
    /// The alias chain, as JSON. Under `store_names`.
    pub chain: Option<String>,
    /// The Extended DNS Error codes of the answer. `None` where nobody recorded them.
    pub extended_errors: Option<Vec<InfoCode>>,
    pub kind: Kind,
    /// The path of the answer, as JSON. Under `store_names`. Left out past [`MAX_PATH_TEXT`].
    pub path: Option<String>,
    /// The transport of the query. Under `store_clients`.
    pub transport: Option<Transport>,
    /// Whether the response has the AA bit. `None` where nobody recorded it.
    pub authoritative: Option<bool>,
}

impl QueryFacts<'_> {
    /// The facts of a query with everything optional left out, for a caller that fills what it
    /// knows.
    pub fn new(at: UnixMillis, qtype: Option<RecordType>, rcode: Rcode, source: Source) -> Self {
        Self {
            at,
            client: None,
            client_name: None,
            client_group: None,
            via: None,
            name: None,
            qtype,
            rcode,
            answers: 0,
            elapsed: Duration::ZERO,
            source,
            upstream: None,
            dnssec: None,
            policy: PolicyState::default(),
            block_group: None,
            block_origin: None,
            block_list: None,
            block_rule: None,
            block_name: None,
            chain: None,
            extended_errors: None,
            kind: Kind::Query,
            path: None,
            transport: None,
            authoritative: None,
        }
    }
}

/// One answered query, as the query log records it.
///
/// Made only by [`QueryRow::new`], which applies the privacy settings. The fields are private, so
/// no caller outside this crate sets one:
///
/// ```compile_fail,E0451
/// use query_log::{Privacy, QueryFacts, QueryRow, Source};
///
/// let facts = QueryFacts::new(tadoru_core::UnixMillis::new(0), None, dns_proto::Rcode::NOERROR, Source::Cache);
/// let row = QueryRow::new(facts, Privacy::STORE_ALL);
/// let _ = QueryRow { at: tadoru_core::UnixMillis::new(1), ..row };
/// ```
///
/// ```compile_fail,E0616
/// use query_log::{Privacy, QueryFacts, QueryRow, Source};
///
/// let facts = QueryFacts::new(tadoru_core::UnixMillis::new(0), None, dns_proto::Rcode::NOERROR, Source::Cache);
/// let mut row = QueryRow::new(facts, Privacy::STORE_ALL);
/// row.names = None;
/// ```
///
/// ```compile_fail,E0616
/// use query_log::{Privacy, QueryFacts, QueryRow, Source};
///
/// let facts = QueryFacts::new(tadoru_core::UnixMillis::new(0), None, dns_proto::Rcode::NOERROR, Source::Cache);
/// let mut row = QueryRow::new(facts, Privacy::STORE_ALL);
/// row.at = tadoru_core::UnixMillis::new(1);
/// ```
///
/// The same lines with the constructor alone build, and a test inside the crate builds the lines
/// that set the fields, so each error above is the privacy of a field:
///
/// ```
/// use query_log::{Privacy, QueryFacts, QueryRow, Source};
///
/// let facts = QueryFacts::new(tadoru_core::UnixMillis::new(0), None, dns_proto::Rcode::NOERROR, Source::Cache);
/// let row = QueryRow::new(facts, Privacy::STORE_ALL);
/// let _ = row.clone();
/// ```
///
/// Its `Debug` shows whether each fact that a switch covers is there, and never the fact, so a
/// log line or the message of a failed assertion holds no name and no client.
#[derive(Clone, PartialEq, Eq)]
pub struct QueryRow {
    pub(crate) at: UnixMillis,
    pub(crate) qtype: Option<RecordType>,
    pub(crate) rcode: Rcode,
    pub(crate) answers: u32,
    pub(crate) elapsed: Duration,
    pub(crate) source: Source,
    pub(crate) dnssec: Option<Validation>,
    pub(crate) policy: PolicyState,
    pub(crate) block_origin: Option<BlockOrigin>,
    pub(crate) block_list: Option<String>,
    pub(crate) extended_errors: Option<Vec<InfoCode>>,
    pub(crate) kind: Kind,
    pub(crate) authoritative: Option<bool>,
    /// The facts that `store_names` covers, or `None` where it was off.
    pub(crate) names: Option<NameFacts>,
    /// The facts that `store_clients` covers, or `None` where it was off.
    pub(crate) clients: Option<ClientFacts>,
    /// The N of the sample that kept this question, set by [`QueryRow::kept_one_in`]. `None` for
    /// every other row, an update or a transfer, which takes no part in the runs of N.
    pub(crate) one_in: Option<OneIn>,
}

/// The facts of a row that `store_names` covers: each is a name, or names part of one.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NameFacts {
    /// The name of the question, as its wire bytes: a copy of at most 255 octets, which the writer
    /// formats into the text of its column, so the query path writes no text for it.
    pub(crate) name: Option<Name<'static>>,
    pub(crate) upstream: Option<Destination>,
    pub(crate) block_rule: Option<String>,
    pub(crate) block_name: Option<String>,
    pub(crate) chain: Option<String>,
    pub(crate) path: Option<String>,
}

/// The facts of a row that `store_clients` covers: each says who asked.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ClientFacts {
    pub(crate) address: Option<IpAddr>,
    pub(crate) name: Option<ClientName>,
    pub(crate) group: Option<GroupName>,
    pub(crate) via: Option<IpAddr>,
    pub(crate) block_group: Option<GroupName>,
    pub(crate) transport: Option<Transport>,
}

impl QueryRow {
    /// The row of `facts`, holding only what `privacy` lets the store hold.
    ///
    /// A fact that a switch that is off covers is dropped here, before it is formatted or copied.
    /// The name of the question is kept as its wire bytes, in one block, and the writer formats
    /// it. A name is at most 255 octets, so it bounds memory by its type. The texts are cut to the
    /// bounds of their columns, on a character boundary, because the queue bounds rows and this
    /// makes it bound memory as well. A path past [`MAX_PATH_TEXT`] is left out whole: a cut JSON
    /// object is a column that no reader can parse.
    pub fn new(facts: QueryFacts<'_>, privacy: Privacy) -> Self {
        // Every field by name, so a new fact does not build until it says where it goes.
        let QueryFacts {
            at,
            client,
            client_name,
            client_group,
            via,
            name,
            qtype,
            rcode,
            answers,
            elapsed,
            source,
            upstream,
            dnssec,
            policy,
            block_group,
            block_origin,
            mut block_list,
            block_rule,
            block_name,
            chain,
            extended_errors,
            kind,
            path,
            transport,
            authoritative,
        } = facts;
        let names = privacy.store_names.then(|| {
            let mut names = NameFacts {
                name: name.map(Name::into_owned),
                upstream,
                block_rule,
                block_name,
                chain,
                path: path.filter(|path| path.len() <= MAX_PATH_TEXT),
            };
            cut(&mut names.block_rule, MAX_RULE_TEXT);
            cut(&mut names.block_name, MAX_NAME_TEXT);
            cut(&mut names.chain, MAX_CHAIN_TEXT);
            names
        });
        let clients = privacy.store_clients.then_some(ClientFacts {
            address: client,
            name: client_name,
            group: client_group,
            via,
            block_group,
            transport,
        });
        cut(&mut block_list, MAX_ROW_TEXT);
        Self {
            at,
            qtype,
            rcode,
            answers,
            elapsed,
            source,
            dnssec,
            policy,
            block_origin,
            block_list,
            extended_errors: extended_errors.map(bounded_codes),
            kind,
            authoritative,
            names,
            clients,
            one_in: None,
        }
    }

    /// This row, kept as one question in `one_in`: in the lists of its hour it weighs `one_in`,
    /// for the questions of its sample that no row holds. Held in memory only, and written as a
    /// run of N where it differs from the row before.
    #[must_use]
    pub fn kept_one_in(self, one_in: OneIn) -> Self {
        Self {
            one_in: Some(one_in),
            ..self
        }
    }

    /// This row with what only its answer knows: when the query arrived, the code, how long the
    /// client waited, and the Extended DNS Error codes. For an update, whose row is made when it
    /// arrives. None of the four is under a switch.
    #[must_use]
    pub fn with_answer(
        self,
        at: UnixMillis,
        rcode: Rcode,
        elapsed: Duration,
        extended_errors: Vec<InfoCode>,
    ) -> Self {
        Self {
            at,
            rcode,
            elapsed,
            extended_errors: Some(bounded_codes(extended_errors)),
            ..self
        }
    }

    /// When the query arrived, in milliseconds since the Unix epoch.
    pub(crate) const fn at(&self) -> i64 {
        self.at.value()
    }

    /// The two groups that `privacy` lets the store hold now. The writer calls it with the
    /// switches of the moment of each insert, so a row made before a switch went off loses that
    /// group there.
    pub(crate) fn covered(&self, privacy: Privacy) -> (Option<&NameFacts>, Option<&ClientFacts>) {
        (
            self.names.as_ref().filter(|_| privacy.store_names),
            self.clients.as_ref().filter(|_| privacy.store_clients),
        )
    }

    /// The octets of the texts that the row writes, for the bound of a store in memory: the names,
    /// the name of the question and the upstream as their columns write them, the word of the
    /// state, and the texts of a block. The writer calls it, so the text of the name is counted
    /// there, with no buffer, and not on the query path.
    pub(crate) fn text_bytes(&self) -> u64 {
        let mut bytes = self.dnssec.map_or(0, |state| state.word().len())
            + self.block_list.as_deref().map_or(0, str::len);
        if let Some(names) = &self.names {
            bytes += [
                names.block_rule.as_deref(),
                names.block_name.as_deref(),
                names.chain.as_deref(),
                names.path.as_deref(),
            ]
            .iter()
            .flatten()
            .map(|text| text.len())
            .sum::<usize>()
                + names.name.as_ref().map_or(0, written_len)
                + names.upstream.as_ref().map_or(0, written_len);
        }
        if let Some(clients) = &self.clients {
            bytes += clients.name.as_ref().map_or(0, |name| name.as_str().len())
                + [clients.group.as_ref(), clients.block_group.as_ref()]
                    .iter()
                    .flatten()
                    .map(|group| group.as_str().len())
                    .sum::<usize>();
        }
        bytes as u64
    }

    /// An upper bound of the bytes of the row in memory, for the bound of the queue. On the query
    /// path, so it formats nothing: a name and a host of an upstream count their longest text.
    pub(crate) fn queue_bytes(&self) -> usize {
        const LONGEST_HOST: usize = 256;
        let texts = |texts: &[Option<&String>]| -> usize {
            texts.iter().flatten().map(|text| text.len()).sum()
        };
        let names = self.names.as_ref().map_or(0, |names| {
            texts(&[
                names.block_rule.as_ref(),
                names.block_name.as_ref(),
                names.chain.as_ref(),
                names.path.as_ref(),
            ]) + names.name.as_ref().map_or(0, Name::wire_len)
                + names.upstream.as_ref().map_or(0, |_| LONGEST_HOST)
        });
        let clients = self.clients.as_ref().map_or(0, |clients| {
            clients.name.as_ref().map_or(0, |name| name.as_str().len())
                + [clients.group.as_ref(), clients.block_group.as_ref()]
                    .iter()
                    .flatten()
                    .map(|group| group.as_str().len())
                    .sum::<usize>()
        });
        std::mem::size_of::<Self>()
            + names
            + clients
            + texts(&[self.block_list.as_ref()])
            + self.code_count() * std::mem::size_of::<InfoCode>()
    }

    /// How many Extended DNS Error codes the row writes.
    pub(crate) fn code_count(&self) -> usize {
        self.extended_errors.as_ref().map_or(0, Vec::len)
    }
}

/// The text of `name` as `queries` holds it, written into `text`: its presentation form, folded.
///
/// On the thread of the writer, from the wire bytes that the row holds. The longest name writes
/// 1004 characters, within [`MAX_NAME_TEXT`], so no name is cut.
pub(crate) fn name_text<'t>(name: &Name<'_>, text: &'t mut String) -> &'t str {
    text.clear();
    // A write to a `String` does not fail.
    let _ = fmt::write(text, format_args!("{name}"));
    fold(text);
    text
}

/// `text` as `queries` holds a name: the ASCII letters in lower case, and every other byte as it
/// is.
///
/// DNS compares names in this way (RFC 4343), and `lower` of SQLite folds in this way too, which
/// migration 10 wrote the older rows with. The presentation form that `Name` writes escapes every
/// byte outside printable ASCII as digits, so no escape changes.
pub(crate) fn fold(text: &mut str) {
    text.make_ascii_lowercase();
}

/// `codes` held to [`MAX_ROW_CODES`]. Rebuilt rather than truncated where it is longer: a truncate
/// keeps the allocation, so a long vector handed in would sit in the queue as a short one with its
/// whole buffer behind it, and the queue bounds memory only where each row does.
fn bounded_codes(codes: Vec<InfoCode>) -> Vec<InfoCode> {
    match codes.len() > MAX_ROW_CODES {
        true => codes[..MAX_ROW_CODES].to_vec(),
        false => codes,
    }
}

/// The length of the text of `value`, counted as it is written, with no buffer.
fn written_len(value: &impl fmt::Display) -> usize {
    struct Count(usize);
    impl fmt::Write for Count {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0 += text.len();
            Ok(())
        }
    }
    let mut count = Count(0);
    let _ = fmt::write(&mut count, format_args!("{value}"));
    count.0
}

/// Whether a fact that a switch covers is there, for a `Debug` that never shows the fact.
struct Held(bool);

impl fmt::Debug for Held {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(if self.0 { "<held>" } else { "None" })
    }
}

impl fmt::Debug for NameFacts {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            name,
            upstream,
            block_rule,
            block_name,
            chain,
            path,
        } = self;
        out.debug_struct("NameFacts")
            .field("name", &Held(name.is_some()))
            .field("upstream", &Held(upstream.is_some()))
            .field("block_rule", &Held(block_rule.is_some()))
            .field("block_name", &Held(block_name.is_some()))
            .field("chain", &Held(chain.is_some()))
            .field("path", &Held(path.is_some()))
            .finish()
    }
}

impl fmt::Debug for ClientFacts {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            address,
            name,
            group,
            via,
            block_group,
            transport,
        } = self;
        out.debug_struct("ClientFacts")
            .field("address", &Held(address.is_some()))
            .field("name", &Held(name.is_some()))
            .field("group", &Held(group.is_some()))
            .field("via", &Held(via.is_some()))
            .field("block_group", &Held(block_group.is_some()))
            .field("transport", &Held(transport.is_some()))
            .finish()
    }
}

impl fmt::Debug for QueryRow {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            at,
            qtype,
            rcode,
            answers,
            elapsed,
            source,
            dnssec,
            policy,
            block_origin,
            block_list,
            extended_errors,
            kind,
            authoritative,
            names,
            clients,
            one_in,
        } = self;
        out.debug_struct("QueryRow")
            .field("at", at)
            .field("qtype", qtype)
            .field("rcode", rcode)
            .field("answers", answers)
            .field("elapsed", elapsed)
            .field("source", source)
            .field("dnssec", &dnssec.map(Validation::word))
            .field("policy", policy)
            .field("block_origin", block_origin)
            .field("block_list", block_list)
            .field("extended_errors", extended_errors)
            .field("kind", kind)
            .field("authoritative", authoritative)
            .field("names", names)
            .field("clients", clients)
            .field("one_in", one_in)
            .finish()
    }
}

impl fmt::Debug for QueryFacts<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            at,
            client,
            client_name,
            client_group,
            via,
            name,
            qtype,
            rcode,
            answers,
            elapsed,
            source,
            upstream,
            dnssec,
            policy,
            block_group,
            block_origin,
            block_list,
            block_rule,
            block_name,
            chain,
            extended_errors,
            kind,
            path,
            transport,
            authoritative,
        } = self;
        out.debug_struct("QueryFacts")
            .field("at", at)
            .field("client", &Held(client.is_some()))
            .field("client_name", &Held(client_name.is_some()))
            .field("client_group", &Held(client_group.is_some()))
            .field("via", &Held(via.is_some()))
            .field("name", &Held(name.is_some()))
            .field("qtype", qtype)
            .field("rcode", rcode)
            .field("answers", answers)
            .field("elapsed", elapsed)
            .field("source", source)
            .field("upstream", &Held(upstream.is_some()))
            .field("dnssec", &dnssec.map(Validation::word))
            .field("policy", policy)
            .field("block_group", &Held(block_group.is_some()))
            .field("block_origin", block_origin)
            .field("block_list", block_list)
            .field("block_rule", &Held(block_rule.is_some()))
            .field("block_name", &Held(block_name.is_some()))
            .field("chain", &Held(chain.is_some()))
            .field("extended_errors", extended_errors)
            .field("kind", kind)
            .field("path", &Held(path.is_some()))
            .field("transport", &Held(transport.is_some()))
            .field("authoritative", authoritative)
            .finish()
    }
}
