//! The scratch root of `tools/differential/run.sh --local-root`, and the replies that the walk
//! reads from a copy of it. `tools/differential/README.md` says how the run uses it.
//!
//! ```text
//! cargo build -p tadoru --example local_root_replies
//! target/debug/examples/local_root_replies --dir DIR --listen 127.0.0.1:5300 --serial 2026121801
//! ```
//!
//! It makes a root zone signed by a new key of `test-signing`, with a ZONEMD record of SIMPLE and
//! SHA-384 and the short timers of the run. It writes `DIR/root.zone`, one record to a line, for
//! BIND to serve, and `DIR/trust-anchors.toml`, which names the key for the state root of a
//! server. Then it builds the index of a local copy from the same records, and answers each query
//! on `--listen`, over UDP and TCP, with `RootIndex::reply` of its question and the ID of the
//! query. So the records that BIND serves and those that the replies come from are one set, and
//! no reader of a zone file stands between them. Once both sockets listen, it prints `ready`. It
//! runs until it is stopped.
//!
//! `--listen` takes a loopback address alone. A missing or bad argument is the exit status 2.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dns_proto::{
    Class, Message, Name, Nsec, RData, Record, RecordType, Serial, Soa, Ttl, TypeBitmap, Zonemd,
};
use resolver::RootIndex;
use resolver::testing::Signed;
use zone::zonemd::HashAlgorithm;

/// The timers of the SOA: a refresh of a minute, a retry of 10 seconds and an expire of 70, the
/// least that the clamps of `[zones]` allow, so the copy of the run expires soon after its source
/// stops.
const TIMERS: (u32, u32, u32) = (60, 10, 70);
/// The lifetime of the SOA set, and its MINIMUM field. They differ, so the SOA of a denial shows
/// the lesser of the two (RFC 2308 section 3).
const SOA_TTL: u32 = 7_200;
const MINIMUM: u32 = 3_600;
/// The lifetime of each NSEC set: the lesser of the lifetime of the SOA and MINIMUM, as RFC 9077
/// section 3 asks of a signer.
const NSEC_TTL: u32 = 3_600;
/// The lifetime of the delegations and the glue, and of the apex NS set and the root servers.
const DAYS_2: u32 = 172_800;
const DAYS_6: u32 = 518_400;
/// The addresses of the two root servers, the fake root servers of the run.
const ROOT_SERVERS: [(&str, Ipv4Addr); 2] = [
    ("a.root-servers.net.", Ipv4Addr::new(192, 0, 2, 1)),
    ("b.root-servers.net.", Ipv4Addr::new(192, 0, 2, 2)),
];

fn main() -> ExitCode {
    let Some(asked) = Asked::read(std::env::args().skip(1)) else {
        eprintln!("usage: local_root_replies --dir DIR --listen LOOPBACK:PORT --serial SERIAL");
        return ExitCode::from(2);
    };
    if !loopback(asked.listen.ip()) {
        eprintln!(
            "local_root_replies: {} is not a loopback address",
            asked.listen
        );
        return ExitCode::from(2);
    }
    let root = Root::new(asked.serial, now());
    if let Err(error) = root.write(&asked.dir) {
        eprintln!("local_root_replies: {}: {error}", asked.dir.display());
        return ExitCode::FAILURE;
    }
    let index = match RootIndex::build(&root.records) {
        Ok(index) => index,
        Err(error) => {
            eprintln!("local_root_replies: the root does not index: {error}");
            return ExitCode::FAILURE;
        }
    };
    let (udp, tcp) = match bind(asked.listen) {
        Ok(sockets) => sockets,
        Err(error) => {
            eprintln!("local_root_replies: {}: {error}", asked.listen);
            return ExitCode::FAILURE;
        }
    };
    println!("ready");
    serve(index, udp, tcp);
    ExitCode::SUCCESS
}

/// The arguments.
struct Asked {
    dir: PathBuf,
    listen: SocketAddr,
    serial: u32,
}

impl Asked {
    fn read(mut args: impl Iterator<Item = String>) -> Option<Self> {
        let (mut dir, mut listen, mut serial) = (None, None, None);
        while let Some(key) = args.next() {
            let value = args.next()?;
            match key.as_str() {
                "--dir" => dir = Some(PathBuf::from(value)),
                "--listen" => listen = Some(value.parse().ok()?),
                "--serial" => serial = Some(value.parse().ok()?),
                _ => return None,
            }
        }
        Some(Self {
            dir: dir?,
            listen: listen?,
            serial: serial?,
        })
    }
}

/// The seconds since 1970 of the clock of this machine.
fn now() -> u32 {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    u32::try_from(seconds).unwrap_or(u32::MAX)
}

/// The scratch root, its key, and the window of its signatures.
struct Root {
    key: Signed,
    records: Vec<Record<'static>>,
}

impl Root {
    /// The root at `serial`, signed from 2 days before `now` to 14 days after it.
    ///
    /// - The apex: SOA, NS for the two root servers, DNSKEY, NSEC and ZONEMD, each signed.
    /// - `com`: NS for `ns.com` and `ns.net`, the DS set of a key of `com`, and its NSEC, signed.
    ///   `ns.com` has an A and an AAAA set. `ns.net` is the glue of the other cut.
    /// - `net`: NS for `ns.net`, no DS set, and its NSEC, signed. Below it, the A sets of `ns.net`
    ///   and of the root servers.
    fn new(serial: u32, now: u32) -> Self {
        let key = Signed::around_now(".");
        let window = (
            now.saturating_sub(2 * 86_400),
            now.saturating_add(14 * 86_400),
        );
        let sign = |records: Vec<Record<'static>>| key.sign_within(records, window);
        let soa = Soa {
            mname: name(ROOT_SERVERS[0].0),
            rname: name("nstld.verisign-grs.com."),
            serial: Serial::new(serial),
            refresh: TIMERS.0,
            retry: TIMERS.1,
            expire: TIMERS.2,
            minimum: MINIMUM,
        };
        let mut records = Vec::new();
        records.extend(sign(vec![record(".", SOA_TTL, RData::Soa(soa))]));
        records.extend(sign(
            ROOT_SERVERS
                .iter()
                .map(|(server, _)| record(".", DAYS_6, RData::Ns(name(server))))
                .collect(),
        ));
        records.extend(sign(vec![record(
            ".",
            DAYS_2,
            RData::Dnskey(key.dnskey.clone()),
        )]));
        let apex = [
            RecordType::NS,
            RecordType::SOA,
            RecordType::RRSIG,
            RecordType::NSEC,
            RecordType::DNSKEY,
            RecordType::ZONEMD,
        ];
        records.extend(sign(vec![nsec(".", "com.", &apex)]));

        records.push(record("com.", DAYS_2, RData::Ns(name("ns.com."))));
        records.push(record("com.", DAYS_2, RData::Ns(name("ns.net."))));
        let ds = Signed::around_now("com.").ds();
        records.extend(sign(vec![record("com.", 86_400, ds.rdata)]));
        let signed_cut = [
            RecordType::NS,
            RecordType::DS,
            RecordType::RRSIG,
            RecordType::NSEC,
        ];
        records.extend(sign(vec![nsec("com.", "net.", &signed_cut)]));
        records.push(record("ns.com.", DAYS_2, a(192, 0, 2, 10)));
        records.push(record(
            "ns.com.",
            DAYS_2,
            RData::Aaaa(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
        ));

        records.push(record("net.", DAYS_2, RData::Ns(name("ns.net."))));
        let cut = [RecordType::NS, RecordType::RRSIG, RecordType::NSEC];
        records.extend(sign(vec![nsec("net.", ".", &cut)]));
        records.push(record("ns.net.", DAYS_2, a(192, 0, 2, 20)));
        for (server, address) in ROOT_SERVERS {
            records.push(record(server, DAYS_6, RData::A(address)));
        }

        records.extend(sign(vec![zonemd(serial, &records)]));
        Self { key, records }
    }

    /// The text of the zone, one record to a line, each name absolute.
    fn zone_text(&self) -> String {
        let mut text = String::new();
        for record in &self.records {
            text.push_str(&format!(
                "{} {} IN {} {}\n",
                record.name,
                record.ttl.seconds(),
                record.record_type(),
                record.rdata
            ));
        }
        text
    }

    /// `root.zone` and `trust-anchors.toml` in `dir`, which must exist.
    fn write(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::write(dir.join("root.zone"), self.zone_text())?;
        std::fs::write(dir.join("trust-anchors.toml"), self.anchor_file(now()))
    }

    /// The trust anchor file of a state root that trusts the key of this root alone, as the
    /// built-in keys of the server are trusted, with its next check a day after `now`.
    fn anchor_file(&self, now: u32) -> String {
        let key = &self.key.dnskey;
        format!(
            "original_ttl = {DAYS_2}\nlast_attempt = {}\nnext_attempt = {}\n\n[[key]]\ntag = {}\n\
             dnskey = \"{key}\"\nstate = \"valid\"\n",
            stamp(u64::from(now)),
            stamp(u64::from(now) + 86_400),
            key.key_tag(),
        )
    }
}

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap_or_else(Name::root)
}

fn record(owner: &str, ttl: u32, rdata: RData<'static>) -> Record<'static> {
    Record::new(
        name(owner),
        Class::IN,
        Ttl::new(ttl).unwrap_or(Ttl::ZERO),
        rdata,
    )
}

fn a(first: u8, second: u8, third: u8, fourth: u8) -> RData<'static> {
    RData::A(Ipv4Addr::new(first, second, third, fourth))
}

fn nsec(owner: &str, next: &str, types: &[RecordType]) -> Record<'static> {
    let nsec = Nsec {
        next_domain_name: name(next),
        type_bit_maps: TypeBitmap::from_types(types),
    };
    record(owner, NSEC_TTL, RData::Nsec(nsec))
}

/// The ZONEMD record at `serial` of SIMPLE and SHA-384 over `records`.
fn zonemd(serial: u32, records: &[Record<'static>]) -> Record<'static> {
    let digest = zone::zonemd::simple_digest(&Name::root(), records, HashAlgorithm::Sha384);
    let zonemd = Zonemd::new(
        Serial::new(serial),
        1,
        HashAlgorithm::Sha384.value(),
        digest,
    );
    record(".", 86_400, RData::Zonemd(zonemd))
}

/// The moment `seconds` after 1970 as a TOML date and time in UTC.
fn stamp(seconds: u64) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let rest = seconds % 86_400;
    // The civil date of a count of days, by the method of Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// The UDP socket and the TCP listener of `listen`, on one port where `listen` names port 0.
fn bind(listen: SocketAddr) -> std::io::Result<(UdpSocket, TcpListener)> {
    let tcp = TcpListener::bind(listen)?;
    let udp = UdpSocket::bind(tcp.local_addr()?)?;
    Ok((udp, tcp))
}

/// The wire form of the reply of `index` to the query `query`, with the ID of the query, written
/// within `limit` octets. `None` for a query that does not read or asks no question.
fn answer(index: &RootIndex, query: &[u8], limit: usize) -> Option<Vec<u8>> {
    let query = Message::parse(query).ok()?;
    let question = query.questions.first()?;
    let mut reply = index.reply(question);
    reply.id = query.id;
    let mut out = Vec::new();
    reply.write_within(&mut out, limit).ok()?;
    Some(out)
}

/// Answer each query on `udp` in one thread and each connection of `tcp` in a thread of its own,
/// until the process is stopped.
fn serve(index: RootIndex, udp: UdpSocket, tcp: TcpListener) {
    let index: &'static RootIndex = Box::leak(Box::new(index));
    std::thread::spawn(move || serve_udp(index, &udp));
    for stream in tcp.incoming().flatten() {
        std::thread::spawn(move || serve_stream(index, stream));
    }
}

/// Over UDP, a reply is written within the payload size of the query, or 512 octets with no EDNS
/// (RFC 6891 section 6.2.5), and sets TC where it does not fit.
fn serve_udp(index: &RootIndex, udp: &UdpSocket) {
    let mut buffer = [0u8; 65_535];
    while let Ok((length, from)) = udp.recv_from(&mut buffer) {
        let query = &buffer[..length];
        let limit = Message::parse(query)
            .ok()
            .and_then(|query| query.edns.map(|edns| edns.payload_size))
            .map_or(512, |size| usize::from(size.max(512)));
        if let Some(reply) = answer(index, query, limit) {
            let _ = udp.send_to(&reply, from);
        }
    }
}

/// Over TCP, each message has its two octets of length (RFC 1035 section 4.2.2), and a reply has
/// room for 65,535 octets.
fn serve_stream(index: &RootIndex, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    loop {
        let mut length = [0u8; 2];
        if stream.read_exact(&mut length).is_err() {
            return;
        }
        let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        let Some(reply) = answer(index, &query, usize::from(u16::MAX)) else {
            return;
        };
        let Ok(size) = u16::try_from(reply.len()) else {
            return;
        };
        let mut framed = size.to_be_bytes().to_vec();
        framed.extend(reply);
        if stream.write_all(&framed).is_err() {
            return;
        }
    }
}

/// Whether `address` is loopback, which `--listen` must be.
fn loopback(address: IpAddr) -> bool {
    address.is_loopback()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::{Edns, Opcode, Question};

    const SERIAL: u32 = 2_026_121_801;

    fn root() -> Root {
        Root::new(SERIAL, now())
    }

    /// The tool on a free port of loopback, serving `root`.
    fn serving(root: &Root) -> (RootIndex, SocketAddr) {
        let index = RootIndex::build(&root.records).unwrap();
        let (udp, tcp) = bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        let address = tcp.local_addr().unwrap();
        let served = RootIndex::build(&root.records).unwrap();
        std::thread::spawn(move || serve(served, udp, tcp));
        (index, address)
    }

    /// A query of `owner type` with DO set and the ID `id`, in its wire form.
    fn query(owner: &str, rtype: RecordType, id: u16) -> (Question<'static>, Vec<u8>) {
        let question = Question {
            name: name(owner),
            qtype: rtype,
            qclass: Class::IN,
        };
        let mut message = Message::query(id, Opcode::QUERY, question.clone());
        let mut edns = Edns::new(1_232);
        edns.dnssec_ok = true;
        message.edns = Some(edns);
        let mut out = Vec::new();
        message.write(&mut out).unwrap();
        (question, out)
    }

    fn ask_tcp(address: SocketAddr, wire: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(address).unwrap();
        let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
        framed.extend_from_slice(wire);
        stream.write_all(&framed).unwrap();
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut reply).unwrap();
        reply
    }

    fn ask_udp(address: SocketAddr, wire: &[u8]) -> Vec<u8> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket.send_to(wire, address).unwrap();
        let mut buffer = [0u8; 65_535];
        let length = socket.recv(&mut buffer).unwrap();
        buffer[..length].to_vec()
    }

    /// The reply of the index to `question`, with the ID `id`.
    fn expected(index: &RootIndex, question: &Question<'_>, id: u16) -> Message<'static> {
        let mut reply = index.reply(question);
        reply.id = id;
        reply
    }

    /// What the wire carries of a reply: its ID, each bit of its header, its code, its sections and
    /// its OPT record. A message read from the wire keeps the low bits of its code in its flags, and
    /// one made in memory keeps them apart, so the code is read whole and the flags bit by bit.
    #[allow(clippy::type_complexity)]
    fn carried(
        reply: &Message<'static>,
    ) -> (
        u16,
        [bool; 7],
        dns_proto::Opcode,
        dns_proto::Rcode,
        [Vec<Record<'static>>; 3],
        Vec<Question<'static>>,
        Option<Edns<'static>>,
    ) {
        let flags = reply.flags;
        (
            reply.id,
            [
                flags.kind() == dns_proto::MessageKind::Response,
                flags.authoritative(),
                flags.truncated(),
                flags.recursion_desired(),
                flags.recursion_available(),
                flags.authentic_data(),
                flags.checking_disabled(),
            ],
            flags.opcode(),
            reply.rcode(),
            [
                reply.answers.clone(),
                reply.authorities.clone(),
                reply.additionals.clone(),
            ],
            reply.questions.clone(),
            reply.edns.clone(),
        )
    }

    #[test]
    fn the_root_indexes_with_its_serial_and_short_timers() {
        let root = root();
        let index = RootIndex::build(&root.records).unwrap();
        assert_eq!(index.serial(), Serial::new(SERIAL));
        let soa = root
            .records
            .iter()
            .find_map(|record| match &record.rdata {
                RData::Soa(soa) => Some((record.ttl.seconds(), soa.clone())),
                _ => None,
            })
            .unwrap();
        assert_eq!(soa.0, SOA_TTL);
        assert_eq!(
            (soa.1.refresh, soa.1.retry, soa.1.expire, soa.1.minimum),
            (60, 10, 70, 3_600)
        );
        // Each NSEC takes the lesser of the SOA lifetime and MINIMUM, as RFC 9077 asks a signer.
        for record in &root.records {
            if record.record_type() == RecordType::NSEC {
                assert_eq!(record.ttl.seconds(), SOA_TTL.min(MINIMUM), "{record}");
            }
        }
    }

    #[test]
    fn the_zonemd_of_the_root_verifies() {
        let root = root();
        let verified = zone::zonemd::verify(&Name::root(), &root.records);
        assert!(
            matches!(verified, zone::zonemd::ZonemdOutcome::Verified { .. }),
            "{verified:?}"
        );
    }

    #[test]
    fn each_line_of_the_zone_file_is_one_record() {
        let root = root();
        let text = root.zone_text();
        assert_eq!(text.lines().count(), root.records.len());
        for (line, record) in text.lines().zip(&root.records) {
            let words: Vec<&str> = line.split_whitespace().collect();
            assert_eq!(words[0], record.name.to_string(), "{line}");
            assert!(words[0].ends_with('.'), "{line}");
            assert_eq!(words[2], "IN", "{line}");
            assert_eq!(words[3], record.record_type().to_string(), "{line}");
        }
    }

    #[test]
    fn the_anchor_file_names_the_key_of_the_root() {
        let root = root();
        let file = root.anchor_file(1_796_000_000);
        assert!(file.contains(&format!("tag = {}\n", root.key.dnskey.key_tag())));
        assert!(file.contains("last_attempt = 2026-11-30T"), "{file}");
        assert!(file.contains("state = \"valid\""));
    }

    #[test]
    fn a_query_over_udp_or_tcp_gets_the_reply_of_the_index_with_its_id() {
        let root = root();
        let (index, address) = serving(&root);
        let (question, wire) = query("no-such-tld.", RecordType::A, 0x1234);
        let want = expected(&index, &question, 0x1234);
        let over_tcp = ask_tcp(address, &wire);
        let got = Message::parse(&over_tcp).unwrap().into_owned();
        assert_eq!(carried(&got), carried(&want));
        let over_udp = ask_udp(address, &wire);
        let got = Message::parse(&over_udp).unwrap().into_owned();
        assert_eq!(carried(&got), carried(&want));
    }

    /// Each question of the list of the run, asked over TCP, gets the reply of the index with the
    /// ID of the query alone changed.
    #[test]
    fn each_question_of_the_run_gets_the_reply_of_the_index_over_tcp() {
        let list = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../tools/differential/local-root/questions.txt");
        let text = std::fs::read_to_string(&list).unwrap();
        let root = root();
        let (index, address) = serving(&root);
        let mut asked = 0;
        for (at, line) in text.lines().enumerate() {
            let words: Vec<&str> = line.split('#').next().unwrap().split_whitespace().collect();
            if words.is_empty() {
                continue;
            }
            let rtype = RecordType::parse(words[1]).unwrap();
            let id = u16::try_from(at + 1).unwrap();
            let (question, wire) = query(words[0], rtype, id);
            let reply = Message::parse(&ask_tcp(address, &wire))
                .unwrap()
                .into_owned();
            assert_eq!(
                carried(&reply),
                carried(&expected(&index, &question, id)),
                "{line}"
            );
            asked += 1;
        }
        assert!(asked >= 20, "the list asks {asked}");
    }

    #[test]
    fn a_listen_address_beyond_loopback_is_refused() {
        assert!(loopback(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(loopback(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!loopback(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
        assert!(!loopback(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    }

    #[test]
    fn the_arguments_read_or_refuse() {
        let read = |args: &[&str]| Asked::read(args.iter().map(|arg| (*arg).to_owned()));
        let asked = read(&[
            "--dir",
            "/tmp/x",
            "--listen",
            "127.0.0.1:5300",
            "--serial",
            "7",
        ])
        .unwrap();
        assert_eq!(asked.serial, 7);
        assert!(read(&["--dir", "/tmp/x", "--listen", "127.0.0.1:5300"]).is_none());
        assert!(read(&["--other", "1"]).is_none());
        assert!(read(&["--listen", "nowhere"]).is_none());
    }
}
