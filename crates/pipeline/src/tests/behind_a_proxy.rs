use super::*;

/// The proxy, which sends every query, and the client it names.
const PROXY: &str = "192.0.2.200";
const CLAIMED: &str = "198.51.100.7";

fn from_proxy() -> QueryContext {
    QueryContext {
        client: crate::tests::peer(SocketAddr::new(PROXY.parse().expect("an address"), 40000)),
        ..context(Transport::Https)
    }
}

fn claiming(client: &str) -> QueryContext {
    from_proxy()
        .with_client_address(client.parse().expect("an address"))
        .expect("a client address")
}

fn one(text: &str) -> dns_proto::IpNet {
    dns_proto::IpNet::parse(text).expect("a range")
}

/// `service` with the encrypted list open, so a reader past the access list sees both
/// documentation addresses. Its default holds the private ranges alone, and a client
/// outside it is refused before the rate limit and answered before the blocking test.
fn opened(service: DnsService) -> DnsService {
    let running = settings_of(&service);
    service.reload(
        Revision::new(2),
        Settings {
            encrypted_recursion: everybody(),
            ..running
        },
    );
    service
}

async fn ask(service: &DnsService, query: &[u8], ctx: QueryContext) -> (Response, Vec<u8>) {
    let mut out = Vec::new();
    let response = service.handle(query, ctx, &mut out).await;
    (response, out)
}

fn rcode(out: &[u8]) -> Rcode {
    Message::parse(out).expect("an answer").rcode()
}

/// A mapped IPv6 address reads as the IPv4 address it carries, which is what the lists
/// hold, however the field was set.
#[test]
fn a_mapped_claim_reads_as_ipv4() {
    let set_directly = QueryContext {
        client_address: Some("::ffff:198.51.100.7".parse().expect("an address")),
        ..from_proxy()
    };
    assert_eq!(
        set_directly.client_ip(),
        CLAIMED.parse::<std::net::IpAddr>().expect("an address")
    );
    let ctx = from_proxy()
        .with_client_address("::ffff:198.51.100.7".parse().expect("an address"))
        .expect("a client address");
    assert_eq!(
        ctx.client_ip(),
        CLAIMED.parse::<std::net::IpAddr>().expect("an address")
    );
    assert_eq!(
        from_proxy().client_ip(),
        PROXY.parse::<std::net::IpAddr>().expect("an address")
    );
}

/// The access list reads the claimed client: the list holds the client and not the proxy.
#[tokio::test]
async fn the_access_list_reads_the_claimed_client() {
    let service = DnsService::new().built_with(Settings {
        recursion: allowing(Vec::new()),
        encrypted_recursion: allowing(vec![one("198.51.100.7/32")]),
        ..zoned_settings()
    });
    let away = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
    let (_, refused) = ask(&service, &away, from_proxy()).await;
    assert_eq!(
        rcode(&refused),
        Rcode::REFUSED,
        "the proxy itself is outside the list"
    );
    let (_, answered) = ask(&service, &away, claiming(CLAIMED)).await;
    assert_ne!(
        rcode(&answered),
        Rcode::REFUSED,
        "the claimed client is inside it"
    );
}

/// The rate limit counts each claimed client on its own, so one busy client behind the
/// proxy does not spend the budget of the others.
#[tokio::test]
async fn the_rate_limit_counts_the_claimed_client() {
    let service = opened(DnsService::new().built_with(Settings {
        rates: tadoru_core::RateLimits::new(1, Vec::new()),
        ..zoned_settings()
    }));
    let nas = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    let (first, _) = ask(&service, &nas, claiming(CLAIMED)).await;
    assert_eq!(first, Response::Answered);
    let (second, _) = ask(&service, &nas, claiming(CLAIMED)).await;
    assert_eq!(
        second,
        Response::AnsweredThenClose,
        "the claimed client is past its limit"
    );
    let (other, _) = ask(&service, &nas, claiming("203.0.113.7")).await;
    assert_eq!(
        other,
        Response::Answered,
        "another client keeps its own budget"
    );
}

/// The client table and the query log read the claimed client: the row names the client
/// the table holds for that address, and stores that address.
#[tokio::test]
async fn the_client_table_and_the_log_read_the_claimed_client() {
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            clients: Arc::new(named("laptop", CLAIMED)),
            ..zoned_settings()
        });
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    ask(&service, &query, claiming(CLAIMED)).await;
    ask(&service, &query, from_proxy()).await;

    let mut rows = wait_for_rows(&telemetry.store, 2);
    rows.sort_by_key(|row| row.client_name.clone());
    assert_eq!(rows[0].client, Some(PROXY.parse().expect("an address")));
    assert_eq!(rows[0].client_name.as_deref(), Some("default"));
    assert_eq!(rows[1].client, Some(CLAIMED.parse().expect("an address")));
    assert_eq!(rows[1].client_name.as_deref(), Some("laptop"));
}

/// The trust of a client subnet option reads the claimed client, because the proxy
/// forwards that client's request. A trusted option picks the client of its network.
#[tokio::test]
async fn the_subnet_trust_reads_the_claimed_client() {
    let mut clients = tadoru_core::Clients::default();
    let id = clients
        .add(
            ClientName::new("branch").expect("a name"),
            tadoru_core::GroupId::DEFAULT,
        )
        .expect("a name");
    clients
        .claim_subnet(one("203.0.113.0/24"), id)
        .expect("a subnet");
    let dir = tempfile::tempdir().unwrap();
    let telemetry = query_log(dir.path());
    let service = service()
        .with_query_log(telemetry.log.clone())
        .built_with(Settings {
            subnets: tadoru_core::SubnetPolicy::new(None, true, vec![one("198.51.100.7/32")]),
            clients: Arc::new(clients),
            ..zoned_settings()
        });
    let query = subnets::carrying(&[0, 1, 24, 0, 203, 0, 113]);
    ask(&service, &query, claiming(CLAIMED)).await;
    ask(&service, &query, from_proxy()).await;

    let mut rows = wait_for_rows(&telemetry.store, 2);
    rows.sort_by_key(|row| row.client_name.clone());
    assert_eq!(
        rows[0].client_name.as_deref(),
        Some("branch"),
        "the trusted option counts"
    );
    assert_eq!(
        rows[1].client_name.as_deref(),
        Some("default"),
        "the proxy alone is not trusted"
    );
}

/// The bypass list reads the claimed client. Other readers ask who the client is, and this
/// is one more.
#[tokio::test]
async fn the_bypass_list_reads_the_claimed_client() {
    let service = opened(blocking(&[], &["example.test"], &[], &[CLAIMED]));
    let query = query_for(b"\x07example\x04test\x00", RecordType::A);
    let (_, blocked) = ask(&service, &query, from_proxy()).await;
    let blocked = Message::parse(&blocked).expect("an answer");
    assert_eq!(
        blocked.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::UNSPECIFIED)
    );
    let (_, bypassed) = ask(&service, &query, claiming(CLAIMED)).await;
    let bypassed = Message::parse(&bypassed).expect("an answer");
    assert_eq!(
        bypassed.answers[0].rdata,
        RData::A(std::net::Ipv4Addr::new(192, 168, 1, 1))
    );
}
