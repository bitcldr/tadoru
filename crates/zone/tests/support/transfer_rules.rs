//! The rules of the records of one transfer of a zone (`docs/12-zone-replication/02-axfr.md`, "The
//! order of the records"), as the fuzz target `zone_read`, the replay of the regressions in
//! `tests/regressions.rs` and the tests of the crate hold them, so all check the same thing. Each
//! includes this file by its path, and no crate exports it. It names `dns-proto` alone, and reads
//! what it checks from its arguments, so it shares no code with the zone.

use dns_proto::{Record, RecordType};

/// The first rule that `order`, the records of a transfer, breaks, or `None` where it keeps them
/// all. `holds` is every record that the zone holds, and `transferable` the transferable part of
/// its digest: the uncompressed form of each, sorted.
///
/// - It is empty, where the zone holds no SOA. Else its first and last records are the one SOA
///   record that the zone holds.
/// - No SOA record sits between the two.
/// - Without its last record, it is the records of `holds`, each once, the same records.
/// - Its forms, without the last record, are `transferable`.
pub fn broken(
    order: &[&Record<'static>],
    holds: &[&Record<'static>],
    transferable: &[Vec<u8>],
) -> Option<String> {
    let soa: Vec<&&Record<'static>> = holds
        .iter()
        .filter(|record| record.record_type() == RecordType::SOA)
        .collect();
    let (Some(first), Some(last)) = (order.first(), order.last()) else {
        return (!soa.is_empty()).then(|| "no record, from a zone that holds its SOA".to_string());
    };
    if soa.len() != 1 || !std::ptr::eq(*first, *soa[0]) {
        return Some(format!("the first record is not the one SOA: {first}"));
    }
    if order.len() < 2 || !std::ptr::eq(*first, *last) {
        return Some(format!("the last record is not the first SOA: {last}"));
    }
    let middle = &order[1..order.len() - 1];
    if let Some(record) = middle
        .iter()
        .find(|record| record.record_type() == RecordType::SOA)
    {
        return Some(format!("an SOA record between the two ends: {record}"));
    }
    let address = |record: &&Record<'static>| std::ptr::from_ref::<Record<'static>>(*record);
    let mut sent: Vec<*const Record<'static>> =
        order[..order.len() - 1].iter().map(address).collect();
    let mut held: Vec<*const Record<'static>> = holds.iter().map(address).collect();
    sent.sort_unstable();
    held.sort_unstable();
    if sent != held {
        return Some(format!(
            "{} records sent for {} records held, or another set",
            sent.len(),
            held.len()
        ));
    }
    let mut forms: Vec<Vec<u8>> = match order[..order.len() - 1]
        .iter()
        .map(|record| {
            let mut form = Vec::new();
            record.write(&mut form).map(|()| form)
        })
        .collect::<Result<_, _>>()
    {
        Ok(forms) => forms,
        Err(error) => return Some(format!("a record does not write: {error}")),
    };
    forms.sort_unstable();
    (forms != transferable).then(|| "the forms are not the transferable part".to_string())
}
