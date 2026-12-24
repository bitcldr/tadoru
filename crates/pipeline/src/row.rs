//! The row of the query log that one answered query makes.

use crate::chase::AliasChain;
use crate::{Asker, Outcome, QueryContext, Relays, Settings, path_text};
use dns_proto::{InfoCode, Message, Question};
use std::time::Duration;
use tadoru_core::ClientName;

/// Record one answered question: as a row where the log keeps it, one in the `sample` of the
/// settings, and as a count of the statistics alone where it does not.
///
/// Every question that the log weighs goes through here, so each row of a question holds the N of
/// the sample that kept it, and its run says how many questions the row stands for. A transfer,
/// an AXFR or an IXFR, answered here or refused, is always a row with no N, as the row of an
/// admitted transfer is: it takes no step of the counter and starts no run of N, so a client that
/// asks for transfers cannot grow the runs, and the lists of its hour weigh it one. A count
/// allocates nothing.
pub(crate) fn record_question(
    log: &query_log::QueryLog,
    request: &Message<'_>,
    response: &Message<'_>,
    ctx: &QueryContext,
    settings: &Settings,
    asker: Asker<'_>,
    (outcome, waited): (Outcome, Duration),
) {
    let transfer = request.questions.first().is_some_and(|question| {
        matches!(
            question.qtype,
            dns_proto::RecordType::AXFR | dns_proto::RecordType::IXFR
        )
    });
    if transfer {
        log.record(row_for(
            log, request, response, ctx, settings, asker, outcome, waited,
        ));
        return;
    }
    let one_in = settings.sample;
    if log.keeps(one_in) {
        let row = row_for(
            log, request, response, ctx, settings, asker, outcome, waited,
        );
        log.record(row.kept_one_in(one_in));
    } else {
        log.count(count_for(
            log, request, response, ctx, settings, &outcome, waited,
        ));
    }
}

/// The count of an answered question that the log keeps no row of: the figures of the statistics,
/// with the transport under `store_clients`, as the row would hold them.
fn count_for(
    log: &query_log::QueryLog,
    request: &Message<'_>,
    response: &Message<'_>,
    ctx: &QueryContext,
    settings: &Settings,
    outcome: &Outcome,
    waited: Duration,
) -> query_log::QueryCount {
    let arrived = arrived_before(waited);
    let facts = query_log::QueryFacts {
        elapsed: waited,
        transport: Some(ctx.transport()),
        authoritative: Some(response.flags.authoritative()),
        ..query_log::QueryFacts::new(
            arrived,
            request.questions.first().map(|question| question.qtype),
            response.rcode(),
            outcome.source,
        )
    };
    log.count_of(&facts, settings.privacy)
}

/// One answered query, as the log records it.
///
/// The redaction happens here, where the row is made, and not on the way out:
/// what is not written cannot leak, through a backup or through an endpoint
/// somebody adds in two years.
#[allow(clippy::too_many_arguments)]
pub(crate) fn row_for(
    log: &query_log::QueryLog,
    request: &Message<'_>,
    response: &Message<'_>,
    ctx: &QueryContext,
    settings: &Settings,
    asker: Asker<'_>,
    outcome: Outcome,
    waited: Duration,
) -> query_log::QueryRow {
    let Outcome {
        source,
        upstream,
        path,
        blocked,
        policy,
        validation,
        extended_errors,
    } = outcome;
    let question = request.questions.first();
    // When the query **arrived**, which is what a range query asks about. The clock
    // is read here and the wait is taken off it, because a slow query recorded at
    // the moment it finished lands in the wrong minute. Found by review.
    let arrived = arrived_before(waited);
    let privacy = settings.privacy;
    let (block_origin, block_list, block_rule, block_name, chain) = match blocked {
        Some(blocked) => (
            Some(blocked.origin),
            blocked.list,
            blocked.rule,
            blocked.name,
            blocked.chain,
        ),
        None => (None, None, None, None, None),
    };
    let facts = query_log::QueryFacts {
        kind: query_log::Kind::Query,
        // A row without the address is still a row, so the totals stay right and
        // only the machine is removed.
        client: Some(ctx.client_ip()),
        // The peer, where a header named the client, so a row behind a load balancer still says
        // which relay carried it. A peer on `doh.sock` has no address, and `client` holds a
        // placeholder for it, so its row has no relay. Found by review.
        via: ctx
            .client_address()
            .filter(|_| !matches!(ctx.relays(), Relays::UnixSocket { .. }))
            .map(|_| ctx.client().ip()),
        // Who asked, by the name the operator wrote. The id was
        // resolved in `handle`, before the decision, because the group it names decides
        // what the query is answered. The row keeps the name and
        // never the id, because a later revision numbers the table again.
        //
        // The name and not `Option`: the table answers for every query, and a query
        // nothing matches is the `default` client. Only a question gets here: an update has
        // its row from `update::row`. So a row with the address stored and
        // no name means an older build wrote it. A clone of a name shares its text.
        client_name: Some(
            settings
                .clients
                .name(asker.client)
                .cloned()
                .unwrap_or_else(ClientName::fallback),
        ),
        // The group that client runs under, for every query and not only a blocked one, so the
        // log answers which policy applied.
        client_group: Some(asker.group.name.clone()),
        name: question.map(|question| question.name.borrowed()),
        qtype: question.map(|question| question.qtype),
        rcode: response.rcode(),
        answers: u32::try_from(response.answers.len()).unwrap_or(u32::MAX),
        elapsed: waited,
        source,
        upstream,
        // A path is built where names are kept: a forward with names off builds none, so its
        // text is seldom made for a row that leaves it out. Where one came anyway, the
        // constructor leaves it out with the other names.
        path: path.and_then(|path| path_text::path_json(&path)),
        dnssec: validation,
        policy,
        // Whose policy blocked it, under the same switch as the client: a group of one machine
        // is that machine's name.
        block_group: block_origin.map(|_| asker.group.name.clone()),
        // Which kind of rule it was, beside the list, and which list. With `store_names` off the
        // rule, the name it matched and the chain are left out, and this still says what
        // matched.
        block_origin,
        block_list,
        block_rule,
        block_name,
        chain,
        // The numbers under neither switch: a code is neither the machine nor the name. The
        // text is not kept, because it holds the list, the rule or the note that the columns
        // above hold under the switches.
        extended_errors: Some(extended_errors.into_iter().map(InfoCode::new).collect()),
        transport: Some(ctx.transport()),
        // The AA bit of the response that the client got, a failure that replaced the answer
        // included.
        authoritative: Some(response.flags.authoritative()),
        ..query_log::QueryFacts::new(arrived, None, response.rcode(), source)
    };
    // Which switch covers which column is the shape of the row, so this names no field. The log
    // stamps the row, so a row that waits through an off of `store_clients` loses its client, and
    // one that waits through an off of `store_names` loses its names.
    log.row_of(facts, privacy)
}

/// Now, in milliseconds since the Unix epoch.
///
/// The wall clock, because a row's time has to mean something to somebody reading
/// it tomorrow. A clock before 1970 gives zero rather than a panic: a wrong
/// timestamp on one row is better than a query path that stops.
pub(crate) fn unix_millis() -> tadoru_core::UnixMillis {
    tadoru_core::UnixMillis::of(std::time::SystemTime::now())
}

/// When a query that has waited `waited` arrived: now, less the wait, and never before the epoch.
pub(crate) fn arrived_before(waited: Duration) -> tadoru_core::UnixMillis {
    let waited = i64::try_from(waited.as_millis()).unwrap_or(i64::MAX);
    tadoru_core::UnixMillis::new(unix_millis().value().saturating_sub(waited).max(0))
}

/// The log row's word for the tier that answered.
///
/// Two enums for one idea, because the crates cannot share one. `blocklist` borrows a
/// `SourceId` in its variant and depends on nothing, and `state` holds what the column stores
/// and cannot name a `blocklist` type. So the translation
/// lives here, where both are in view.
pub(crate) const fn origin_of(origin: blocklist::Origin<'_>) -> query_log::BlockOrigin {
    match origin {
        blocklist::Origin::Source(_) => query_log::BlockOrigin::Source,
        blocklist::Origin::Baseline => query_log::BlockOrigin::Baseline,
        blocklist::Origin::Group => query_log::BlockOrigin::Group,
    }
}

/// The chain as the query log stores it: a JSON array of names, the question's name first.
///
/// JSON because the column holds a list, and a list in a column is a list whole or it is nothing.
/// Built only where a block happened: serializing a chain for every answer is work for a column
/// nobody reads.
///
/// `None` where the answer held no alias, and where the names do not serialize, which nothing in a
/// `Vec<String>` does.
///
/// `None` as well where the text is longer than the column holds. The queue cuts a long column to
/// its bound, and a cut JSON array is a column no reader can parse, so a chain that does not fit
/// is left out whole. Sixteen names of escaped labels can pass four kilobytes. The row still names
/// the target that matched, which is the part an operator acts on. Found by review.
pub(crate) fn chain_json(question: &Question<'_>, chain: &AliasChain) -> Option<String> {
    if chain.targets.is_empty() {
        return None;
    }
    let names: Vec<String> = std::iter::once(question.name.to_string())
        .chain(chain.targets.iter().map(ToString::to_string))
        .collect();
    serde_json::to_string(&names)
        .ok()
        .filter(|text| text.len() <= query_log::MAX_CHAIN_TEXT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wait longer than the clock has run takes the arrival to the epoch, and never before it.
    #[test]
    fn a_wait_past_the_epoch_gives_the_epoch() {
        assert_eq!(arrived_before(Duration::MAX).value(), 0);
    }

    /// A wait of a second puts the arrival a second before now.
    #[test]
    fn a_wait_puts_the_arrival_before_now() {
        let before = unix_millis().value();
        let arrived = arrived_before(Duration::from_secs(1)).value();
        let after = unix_millis().value();
        assert!(
            arrived >= before - 1000 && arrived <= after - 1000,
            "{arrived} is not a second before {before}..{after}"
        );
    }
}
