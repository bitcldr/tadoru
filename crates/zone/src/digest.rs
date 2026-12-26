//! The digest of what a zone serves under one serial, which the serial witness keeps beside the
//! serial.
//!
//! One serial must name one content for every reader, a secondary included. So the digest covers
//! the records that a transfer sends, with the case of each name kept. It also covers the ANAME
//! records, which no transfer sends and which are still content of the zone, in the form
//! that the zone serves them. A record turned off and the time of aging of a record
//! are in neither part, because the zone serves neither of them.

use dns_proto::{Name, Record};

use crate::{AnameOwner, Zone};

/// The context from which BLAKE3 derives the key of the digest. No other hash of the same octets
/// gives the same value, and the context names the version of the rules.
const CONTEXT: &str = "tadoru 2026-10-28 zone content digest version 1";

/// The type field of the form of an ANAME record. ANAME has no type number, and type
/// 65535 is reserved, so no record of a zone has it.
pub(crate) const ANAME_MARK: u16 = u16::MAX;

/// The digest of the content of a zone: a BLAKE3 hash of 32 octets ([`Zone::digest`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentDigest([u8; 32]);

impl ContentDigest {
    /// The version of the rules of [`Zone::digest`]. A build that changes the rules raises it. A
    /// row of the witness of another version, at an equal serial, then moves its serial once.
    pub const VERSION: u16 = 1;

    pub fn new(octets: [u8; 32]) -> Self {
        Self(octets)
    }

    pub fn octets(&self) -> [u8; 32] {
        self.0
    }
}

impl Zone {
    /// The transferable part of [`Zone::digest`]: the uncompressed wire form of each record that
    /// [`Zone::holds`] gives, or that a signed zone serves, sorted by its octets. Each form is what [`Record::write`] writes,
    /// with the case of every name kept. That is the set of records that a transfer of the zone
    /// sends, the SOA with its serial included. It holds no
    /// record turned off, no ANAME and no time of aging.
    pub fn transferable(&self) -> Vec<Vec<u8>> {
        sorted(self.served_records().map(wire_form))
    }

    /// The digest of the content of the zone, version [`ContentDigest::VERSION`].
    ///
    /// It hashes two parts in this order. The first is [`Zone::transferable`]. The second is the
    /// ANAME records: for each owner and each of its targets, the owner, the type mark 65535, the
    /// lifetime of the set and the target, sorted by these octets. Each part
    /// starts with the count of its forms, and each form with its length, each as eight octets in
    /// network order. So the digest does not depend on the order in which the zone was built, and
    /// no two contents give the same stream.
    pub fn digest(&self) -> ContentDigest {
        crate::counts::walked();
        self.digest_of(self.transferable())
    }

    /// [`Zone::digest`] of the source alone: the records that [`Zone::holds`] gives, with the SOA
    /// of the source, and no record of a signed form. For a zone that is not signed the two are
    /// one.
    pub fn source_digest(&self) -> ContentDigest {
        self.digest_of(sorted(self.holds().map(wire_form)))
    }

    /// The digest of `records`, the sorted wire forms of one form of the zone, and of its ANAME
    /// records.
    fn digest_of(&self, records: Vec<Vec<u8>>) -> ContentDigest {
        let anames = self.anames().into_iter().flat_map(|owner| {
            owner
                .targets()
                .iter()
                .map(move |target| aname_form(owner, target))
        });
        let mut hasher = Hasher::new(records.len() as u64);
        for form in &records {
            hasher.form(form);
        }
        hasher.finish(&sorted(anames))
    }
}

impl crate::copy::RootRecords {
    /// The witness digest of the copy of the root, version [`ContentDigest::VERSION`], by the rules
    /// of [`Zone::digest`]: the first part is the wire form of each record that the source sent,
    /// sorted, the records that a signer makes included, and the second part, the ANAME records,
    /// is empty. So a root with no record of a signer gives the digest of a zone of the same
    /// records. This is the digest that the serial witness keeps, not the ZONEMD digest.
    pub fn digest(&self) -> ContentDigest {
        let records = sorted(self.received().map(wire_form));
        let mut hasher = Hasher::new(records.len() as u64);
        for form in &records {
            hasher.form(form);
        }
        hasher.finish(&[])
    }
}

fn sorted(forms: impl Iterator<Item = Vec<u8>>) -> Vec<Vec<u8>> {
    let mut forms: Vec<Vec<u8>> = forms.collect();
    forms.sort_unstable();
    forms
}

/// The digest of one content, fed with one form at a time, in their sorted order: the count of the
/// records, each record form after its length, then the ANAME forms.
pub(crate) struct Hasher(blake3::Hasher);

impl Hasher {
    pub(crate) fn new(records: u64) -> Self {
        let mut hasher = blake3::Hasher::new_derive_key(CONTEXT);
        hasher.update(&records.to_be_bytes());
        Self(hasher)
    }

    /// The next form, after its length.
    pub(crate) fn form(&mut self, form: &[u8]) {
        self.0.update(&(form.len() as u64).to_be_bytes());
        self.0.update(form);
    }

    pub(crate) fn finish(mut self, anames: &[Vec<u8>]) -> ContentDigest {
        self.0.update(&(anames.len() as u64).to_be_bytes());
        for form in anames {
            self.form(form);
        }
        ContentDigest(*self.0.finalize().as_bytes())
    }
}

/// The uncompressed wire form of `record`, as [`Record::write`] writes it. It cannot fail: an
/// RDATA past 65,535 octets, which the reader of a zone refuses, writes 65,535 as its length.
/// The length in front of each form keeps such a form apart from every other.
pub(crate) fn wire_form(record: &Record<'_>) -> Vec<u8> {
    let mut form = Vec::with_capacity(record.name.wire_len() + 32);
    record.name.write(&mut form);
    form.extend_from_slice(&record.record_type().value().to_be_bytes());
    form.extend_from_slice(&record.class.value().to_be_bytes());
    form.extend_from_slice(&record.ttl.seconds().to_be_bytes());
    let rdlength_at = form.len();
    form.extend_from_slice(&[0, 0]);
    record.rdata.write(&mut form);
    let rdlength = u16::try_from(form.len() - rdlength_at - 2).unwrap_or(u16::MAX);
    if let Some(field) = form.get_mut(rdlength_at..rdlength_at + 2) {
        field.copy_from_slice(&rdlength.to_be_bytes());
    }
    form
}

/// The form of one ANAME record as the zone serves it: the owner, [`ANAME_MARK`], the lifetime of
/// the set of the owner, and the target, each name in lower case.
///
/// The zone keeps one ANAME set per owner, not each record (`Zone::aname_owners`). The set holds
/// the smallest lifetime of its records, which is the lifetime of each answer at the owner. It
/// holds the first spelling of the owner and of each target, and a target that differs from another
/// in case alone is the same target. No answer carries the spelling of an ANAME name: an answer at
/// the owner is named for the question, and a target is a name that the flattening task asks
/// for. So the form takes what the zone serves. Two files with the same set in other lifetimes
/// above the smallest, or in other spellings, or in another order, give one form.
fn aname_form(owner: &AnameOwner, target: &Name<'_>) -> Vec<u8> {
    let mut form = Vec::with_capacity(owner.name().wire_len() + target.wire_len() + 6);
    write_lowercase(owner.name(), &mut form);
    form.extend_from_slice(&ANAME_MARK.to_be_bytes());
    form.extend_from_slice(&owner.ttl().seconds().to_be_bytes());
    write_lowercase(target, &mut form);
    form
}

/// Append the wire form of `name` with each ASCII letter in lower case. A length octet is at most
/// 63, below every letter, so only the octets of the labels change.
pub(crate) fn write_lowercase(name: &Name<'_>, out: &mut Vec<u8>) {
    out.extend(name.wire().iter().map(u8::to_ascii_lowercase));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::ZoneId;

    const HEAD: &str = "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\n\
                        ns IN A 192.168.1.2\n";

    fn zone(body: &str) -> Zone {
        Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &format!("{HEAD}{body}"),
        )
        .unwrap()
    }

    /// The A records at `a.home.arpa`, in the order that the zone holds them.
    fn at_a(zone: &Zone) -> Vec<String> {
        zone.holds()
            .filter(|record| record.name.to_string() == "a.home.arpa.")
            .map(ToString::to_string)
            .collect()
    }

    /// Two files with the same records in two orders give one digest. The zone keeps the records
    /// of one name and one type in the order of the file, so the two zones hold them in two orders.
    #[test]
    fn the_order_of_the_file_leaves_the_digest_alone() {
        let mut lines: Vec<String> = (0..40)
            .map(|host| format!("h{host} IN A 192.0.2.{host}\n"))
            .collect();
        lines.push(String::from("a IN A 198.51.100.1\n"));
        lines.push(String::from("a IN A 198.51.100.2\n"));
        lines.push(String::from("a IN TXT \"text\"\n"));
        let forward = zone(&lines.concat());
        lines.reverse();
        let backward = zone(&lines.concat());

        assert_ne!(
            at_a(&forward),
            at_a(&backward),
            "the setup holds two orders"
        );
        assert_eq!(forward.transferable(), backward.transferable());
        assert_eq!(forward.digest(), backward.digest());
    }

    /// A change of one record, of one lifetime, of the case of one name, and of the serial each
    /// give another digest and another transferable part. The control reads the same text twice.
    #[test]
    fn each_change_of_content_gives_another_digest() {
        let body = "nas IN A 192.168.1.10\nwww IN CNAME nas\n";
        let base = zone(body);
        assert_eq!(
            base.digest(),
            zone(body).digest(),
            "the same text, one digest"
        );
        assert_eq!(base.transferable(), zone(body).transferable());

        let changes = [
            (
                "a record",
                String::from("nas IN A 192.168.1.11\nwww IN CNAME nas\n"),
            ),
            (
                "a lifetime",
                String::from("nas 301 IN A 192.168.1.10\nwww IN CNAME nas\n"),
            ),
            (
                "the case of an owner",
                String::from("Nas IN A 192.168.1.10\nwww IN CNAME nas\n"),
            ),
            (
                "the case of a target",
                String::from("nas IN A 192.168.1.10\nwww IN CNAME NAS\n"),
            ),
        ];
        for (what, changed) in changes {
            let changed = zone(&changed);
            assert_ne!(changed.transferable(), base.transferable(), "{what}");
            assert_ne!(changed.digest(), base.digest(), "{what}");
        }
        let moved = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &format!("{HEAD}{body}").replacen("admin 1 3600", "admin 2 3600", 1),
        )
        .unwrap();
        assert_eq!(moved.soa().serial, 2);
        assert_ne!(moved.transferable(), base.transferable(), "the serial");
        assert_ne!(moved.digest(), base.digest(), "the serial");
    }

    /// A record turned off and a time of aging leave the digest alone. The control of each: the
    /// same record served changes it, and the zone with the time holds the time.
    #[test]
    fn a_record_turned_off_and_a_time_of_aging_leave_the_digest_alone() {
        let base = zone("nas IN A 192.168.1.10\n");

        let off = zone("nas IN A 192.168.1.10\n;off old IN A 192.168.1.20\n");
        assert_eq!(off.turned_off().len(), 1, "the setup turns a record off");
        assert_eq!(off.digest(), base.digest());
        let served = zone("nas IN A 192.168.1.10\nold IN A 192.168.1.20\n");
        assert_ne!(served.digest(), base.digest(), "the same record served");

        let aged = zone("nas IN A 192.168.1.10 ;refreshed=2026-10-21T12:00:00Z\n");
        assert_eq!(aged.times().len(), 1, "the setup holds a time");
        assert!(base.times().is_empty());
        assert_ne!(aged, base, "the two zones differ in the time alone");
        assert_eq!(aged.digest(), base.digest());
    }

    /// The ANAME part changes with a target, with the lifetime of the set, with a second target
    /// and with an ANAME added. Each leaves the transferable part alone, because no transfer sends
    /// an ANAME. The control reads the same text twice.
    #[test]
    fn the_aname_part_changes_with_a_target_and_leaves_the_transferable_part_alone() {
        let body = "www IN ANAME lb.example.net.\n";
        let base = zone(body);
        assert_eq!(
            base.digest(),
            zone(body).digest(),
            "the same text, one digest"
        );

        let changes = [
            ("a target", "www IN ANAME lb2.example.net.\n"),
            ("a lifetime", "www 60 IN ANAME lb.example.net.\n"),
            (
                "a second target",
                "www IN ANAME lb.example.net.\nwww IN ANAME lb2.example.net.\n",
            ),
            ("no ANAME", ""),
        ];
        for (what, changed) in changes {
            let changed = zone(changed);
            assert_eq!(changed.transferable(), base.transferable(), "{what}");
            assert_ne!(changed.digest(), base.digest(), "{what}");
        }
    }

    /// Each form is the uncompressed wire form, with the case of each name kept, and the forms
    /// come sorted, one for each record of the zone. The expected octets are written by hand from
    /// RFC 1035 section 4.1.3.
    #[test]
    fn the_forms_are_the_uncompressed_wire_forms_with_the_case_kept() {
        let zone = zone("Nas IN A 192.168.1.10\n");
        let forms = zone.transferable();
        assert_eq!(forms.len(), zone.holds().count());
        assert!(
            forms.windows(2).all(|pair| pair[0] < pair[1]),
            "sorted, each once"
        );

        let home = b"\x04home\x04arpa\x00";
        let nas = [
            b"\x03Nas".as_slice(),
            home,
            b"\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04",
        ]
        .concat();
        let nas = [nas.as_slice(), &[192, 168, 1, 10]].concat();
        assert!(
            forms.contains(&nas),
            "the A record with its owner as written"
        );
        let ns = [
            home.as_slice(),
            b"\x00\x02\x00\x01\x00\x00\x01\x2c\x00\x0e\x02ns",
            home,
        ]
        .concat();
        assert!(forms.contains(&ns), "the NS record with its target in full");
    }

    /// The ANAME part holds what the zone serves: one set per owner, with the smallest lifetime
    /// and each target once in any case. Files that write the same set in other lifetimes above
    /// the smallest, in other spellings of an owner or a target, or in another order, give the
    /// same set and one digest. Each such pair is checked to hold the same set, the lifetime and the
    /// targets the query path reads. The control: a change of the smallest lifetime changes the set
    /// and the digest.
    #[test]
    fn the_aname_part_follows_the_set_that_the_zone_serves() {
        let set = |zone: &Zone| {
            let owner = zone.anames()[0];
            let targets: Vec<String> = owner
                .targets()
                .iter()
                .map(|target| target.to_string().to_ascii_lowercase())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            (
                owner.name().to_string().to_ascii_lowercase(),
                owner.ttl().seconds(),
                targets,
            )
        };
        let pairs = [
            (
                "www 60 IN ANAME a.example.net.\nwww 300 IN ANAME b.example.net.\n",
                "www 300 IN ANAME a.example.net.\nwww 60 IN ANAME b.example.net.\n",
            ),
            (
                "www IN ANAME LB.example.net.\nwww IN ANAME lb.example.net.\n",
                "www IN ANAME lb.example.net.\nwww IN ANAME LB.example.net.\n",
            ),
            (
                "WWW IN ANAME lb.example.net.\nwww IN ANAME lb2.example.net.\n",
                "www IN ANAME lb2.example.net.\nWWW IN ANAME lb.example.net.\n",
            ),
        ];
        for (one, other) in pairs {
            let (one, other) = (zone(one), zone(other));
            assert_eq!(set(&one), set(&other), "the zone serves one set");
            assert_eq!(one.digest(), other.digest(), "{:?}", set(&one));
        }
        let first = zone(pairs[0].0);
        assert_eq!(set(&first).1, 60);
        let smaller = zone("www 30 IN ANAME a.example.net.\nwww 300 IN ANAME b.example.net.\n");
        assert_ne!(set(&smaller), set(&first));
        assert_ne!(smaller.digest(), first.digest(), "the smallest lifetime");
    }

    /// A delegation is content: the NS and DS sets of a cut and its glue are in the transferable
    /// part, and a change of each gives another digest. The control reads the same text twice.
    #[test]
    fn the_records_of_a_cut_and_its_glue_are_in_the_digest() {
        let body = "kids IN NS ns.kids\n\
                    kids IN DS 60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118\n\
                    ns.kids IN A 192.168.2.2\n";
        let base = zone(body);
        assert_eq!(
            base.digest(),
            zone(body).digest(),
            "the same text, one digest"
        );
        let cut = base
            .cut_at(&Name::from_text("kids.home.arpa").unwrap())
            .unwrap();
        assert_eq!(
            (cut.ns().len(), cut.ds().len(), cut.glue().count()),
            (1, 1, 1)
        );
        assert_eq!(base.transferable().len(), base.holds().count());
        assert_eq!(base.holds().count(), zone("").holds().count() + 3);

        let changes = [
            (
                "the server of the cut",
                body.replace("IN NS ns.kids", "IN NS ns2.kids")
                    .replace("ns.kids IN A", "ns2.kids IN A"),
            ),
            ("the DS", body.replace("60485 5 1", "60486 5 1")),
            ("the glue", body.replace("192.168.2.2", "192.168.2.3")),
        ];
        for (what, changed) in changes {
            let changed = zone(&changed);
            assert_ne!(changed.transferable(), base.transferable(), "{what}");
            assert_ne!(changed.digest(), base.digest(), "{what}");
        }
    }

    /// The rules of version 1, as a stream written by hand: the derived key, the count of the
    /// transferable forms, each form after its length, then the same for the ANAME forms. A change
    /// of the rules that keeps the version fails here.
    #[test]
    fn the_digest_of_version_1_hashes_this_stream() {
        let zone = Zone::read(
            ZoneId::new("t").unwrap(),
            Name::from_text("t").unwrap(),
            "$TTL 300\n@ IN SOA ns admin 1 2 3 4 5\n@ IN NS ns\nns IN A 192.0.2.1\n\
             @ IN ANAME LB.Example.\n",
        )
        .unwrap();
        let ns = b"\x01t\x00\x00\x02\x00\x01\x00\x00\x01\x2c\x00\x06\x02ns\x01t\x00".to_vec();
        let soa = [
            b"\x01t\x00\x00\x06\x00\x01\x00\x00\x01\x2c\x00\x23".as_slice(),
            b"\x02ns\x01t\x00\x05admin\x01t\x00",
            &[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5],
        ]
        .concat();
        let address = b"\x02ns\x01t\x00\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04\xc0\x00\x02\x01";
        let aname = b"\x01t\x00\xff\xff\x00\x00\x01\x2c\x02lb\x07example\x00";

        let mut stream = Vec::new();
        stream.extend_from_slice(&3u64.to_be_bytes());
        for form in [ns.as_slice(), &soa, address] {
            stream.extend_from_slice(&(form.len() as u64).to_be_bytes());
            stream.extend_from_slice(form);
        }
        stream.extend_from_slice(&1u64.to_be_bytes());
        stream.extend_from_slice(&(aname.len() as u64).to_be_bytes());
        stream.extend_from_slice(aname);
        let mut hasher =
            blake3::Hasher::new_derive_key("tadoru 2026-10-28 zone content digest version 1");
        hasher.update(&stream);

        assert_eq!(zone.digest().octets(), *hasher.finalize().as_bytes());
    }

    /// The data of the ZONEMD record of RFC 8976 section 2.4: the serial 2018031500, the scheme
    /// SIMPLE, the algorithm SHA-384, and a digest of 48 octets.
    const ZONEMD: &str = "7848B78C0101FEBE3D4CE2EC2FFA4BA99D46CD69D6D29711E55217057BEE\
                          7EB1A7B641A47BA7FED2DD5B97AE499FAFA4F22C6BD647DE";

    fn octets(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    fn hex(octets: &[u8]) -> String {
        octets.iter().map(|octet| format!("{octet:02x}")).collect()
    }

    /// One record of class IN from its wire form, as a transfer gives it.
    fn wire(owner: &str, rtype: u16, data: &[u8]) -> Record<'static> {
        let mut bytes = Vec::new();
        Name::from_text(owner).unwrap().write(&mut bytes);
        bytes.extend_from_slice(&rtype.to_be_bytes());
        bytes.extend_from_slice(&dns_proto::Class::IN.value().to_be_bytes());
        bytes.extend_from_slice(&300u32.to_be_bytes());
        bytes.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(data);
        Record::parse(&bytes, 0).unwrap().0.into_owned()
    }

    /// The digest of the witness and the record key of a copy stay the same for a zone that holds
    /// records of type 63, ZONEMD: the values here were computed by the build that held the type
    /// as opaque data, before it had a variant of its own. A changed digest at an equal serial is
    /// a refusal of a secondary, and a changed key is another record of a set. The zone file holds
    /// an apex ZONEMD of the RFC and one below the apex with a digest of 13 octets. The copy holds
    /// both, and an apex record of 5 octets, too short for the three fields. The copy text that the
    /// older build wrote names the type `TYPE63`, and it reads to the same copy.
    #[test]
    fn a_zonemd_record_keeps_the_digest_of_the_witness_and_the_key_of_a_copy() {
        let below = "00000001010142424242424242424242424242";
        let file = Zone::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &format!(
                "{HEAD}@ IN TYPE63 \\# 54 {ZONEMD}\nsub IN TYPE63 \\# {} {below}\n",
                below.len() / 2
            ),
        )
        .unwrap();
        assert_eq!(
            file.holds()
                .filter(|record| record.record_type().value() == 63)
                .count(),
            2
        );
        assert_eq!(
            hex(&file.digest().octets()),
            "172da2d6821044ff871d13153a197b5cf0553ab9baf33616ca4f8e4b31bc98e0"
        );

        let records = vec![
            wire(
                "home.arpa",
                6,
                &octets(
                    "026e7304686f6d650461727061000561646d696e04686f6d650461727061\
                     000000000100000e100000025800093a800000012c",
                ),
            ),
            wire("home.arpa", 2, &octets("026e7304686f6d65046172706100")),
            wire("ns.home.arpa", 1, &[192, 168, 1, 2]),
            wire("home.arpa", 63, &octets(ZONEMD)),
            wire("home.arpa", 63, &octets("0000000101")),
            wire("sub.home.arpa", 63, &octets(below)),
        ];
        let copy = crate::copy::Copy::whole(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            records,
        )
        .unwrap();
        assert_eq!(
            hex(&copy.zone().digest().octets()),
            "138d32649c6202b8aa18e1d1d4dea744be171a4204bb4d390ecec69804938120"
        );
        let keys: Vec<(String, u16, String)> = copy
            .received()
            .filter(|record| record.record_type().value() == 63)
            .map(|record| {
                let (owner, rtype, data) = crate::record_key(record);
                (hex(&owner), rtype.value(), hex(&data))
            })
            .collect();
        let key = |owner: &str, data: &str| (owner.to_owned(), 63, data.to_owned());
        assert_eq!(
            keys,
            [
                key("0373756204686f6d650461727061", below),
                key("04686f6d650461727061", "0000000101"),
                key("04686f6d650461727061", &ZONEMD.to_ascii_lowercase()),
            ]
        );

        let older = format!(
            ";tadoru secondary copy, form 1\n;serial=1\n;from=10.0.0.53:53\n\
             ;transferred=2026-11-29T10:00:00Z\n;expires=2026-12-06T10:00:00Z\n\
             home.arpa. 300 IN SOA ns.home.arpa. admin.home.arpa. 1 3600 600 604800 300\n\
             home.arpa. 300 IN NS ns.home.arpa.\nns.home.arpa. 300 IN A 192.168.1.2\n\
             home.arpa. 300 IN TYPE63 \\# 54 {ZONEMD}\nhome.arpa. 300 IN TYPE63 \\# 5 0000000101\n\
             sub.home.arpa. 300 IN TYPE63 \\# {} {below}\n",
            below.len() / 2
        );
        let (_, read) = crate::copy::Copy::read(
            ZoneId::new("home-arpa").unwrap(),
            Name::from_text("home.arpa").unwrap(),
            &older,
        )
        .unwrap();
        assert!(read.received().eq(copy.received()));
        assert_eq!(read.zone().digest(), copy.zone().digest());
    }
}
