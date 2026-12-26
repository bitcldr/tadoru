//! A secondary with a copy that its primary signs: the fields `denial` and
//! `signatures_end` of its copy.

use zone::fixtures::{CopyChain, signed_copy};

use super::*;

/// The copy of `copy.test` at `serial` with the chain `chain`.
fn signed(serial: u32, chain: CopyChain) -> zone::copy::Copy {
    let plain = copy_of(serial, "");
    let records = signed_copy(plain.zone(), &[chain], 1);
    let apex = plain.zone().apex().clone();
    zone::copy::Copy::whole_signed(copy_id(), apex, records).unwrap()
}

fn nsec3() -> CopyChain {
    CopyChain::Nsec3 {
        salt: Vec::new(),
        iterations: 0,
        named: true,
    }
}

impl Served {
    /// Load the copy at `serial` with the chain `chain`, as its primary signs it.
    pub(crate) fn load_signed(&self, serial: u32, chain: CopyChain) {
        let from = "192.0.2.53:53".parse().unwrap();
        let (copy, now) = (signed(serial, chain), now_seconds());
        self.load_copy(copy, from, now, config::CopyTransfer::Whole);
    }
}

/// `denial` names the chain of the copy, is absent for a copy with no signature, and stays for a
/// zone that is stopped. It comes from the zone that gives the serial: a read that took its view
/// before a transfer has the serial and the chain of the copy before. Breaks: a stop that loses the
/// form, and a form from the book of the applier.
#[tokio::test]
async fn the_copy_names_the_chain_of_its_own_serial() {
    let served = served();
    let read = async || {
        let row = served.one().await;
        let copy = &row["secondary"]["copy"];
        (copy["serial"].clone(), copy["denial"].clone())
    };
    served.load(5, "");
    assert_eq!(read().await, (json!(5), Value::Null));
    served.load_signed(6, CopyChain::Nsec);
    assert_eq!(read().await, (json!(6), json!("nsec")));

    let before = served.served_zone();
    served.load_signed(7, nsec3());
    let row = crate::zone_secondary::row_of(&before, None, None, None, SystemTime::now());
    let copy = serde_json::to_value(row.copy).unwrap();
    assert_eq!(
        (&copy["serial"], &copy["denial"]),
        (&json!(6), &json!("nsec"))
    );
    assert_eq!(read().await, (json!(7), json!("nsec3")));

    served.expire();
    let row = served.one().await;
    assert_eq!(row["serving"], "expired", "{row}");
    assert_eq!(read().await, (json!(7), json!("nsec3")));
}

/// `signatures_end` is the end of the first set of the copy that loses its signature, absent for a copy with none, and it
/// goes on for a zone that is stopped. It comes from the zone that gives the serial. Break: the time from
/// the zone that serves now in a row of another view.
#[tokio::test]
async fn the_copy_says_when_its_first_signature_ends() {
    let served = served();
    let read = async || {
        let row = served.one().await;
        let copy = &row["secondary"]["copy"];
        (copy["serial"].clone(), copy["signatures_end"].clone())
    };
    let load = |serial, end: u32| {
        let copy = copy_of(serial, "");
        let mut records = signed_copy(copy.zone(), &[CopyChain::Nsec], 1);
        zone::fixtures::set_times(&mut records, |record| {
            let first = matches!(&record.rdata, dns_proto::RData::Rrsig(rrsig)
                if rrsig.type_covered() == dns_proto::RecordType::NS);
            Some((1_700_000_000, if first { end } else { end + 9 }))
        });
        let apex = copy.zone().apex().clone();
        let copy = zone::copy::Copy::whole_signed(copy_id(), apex, records).unwrap();
        let from = "192.0.2.53:53".parse().unwrap();
        served.load_copy(copy, from, now_seconds(), config::CopyTransfer::Whole);
    };
    served.load(5, "");
    assert_eq!(read().await, (json!(5), Value::Null));
    load(6, 1_750_000_000);
    assert_eq!(read().await, (json!(6), json!(1_750_000_000)));
    let before = served.served_zone();
    load(7, 1_999_999_999);
    assert_eq!(read().await, (json!(7), json!(1_999_999_999)));
    let row = crate::zone_secondary::row_of(&before, None, None, None, SystemTime::now());
    let copy = serde_json::to_value(row.copy).unwrap();
    assert_eq!(copy["signatures_end"], json!(1_750_000_000));
    served.expire();
    assert_eq!(read().await, (json!(7), json!(1_999_999_999)));
}
