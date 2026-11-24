use super::*;

/// A query for `nas.example.test` with an OPT record holding one option of code 8 with
/// `value`, written byte by byte, so a malformed option can be sent too.
pub(super) fn carrying(value: &[u8]) -> Vec<u8> {
    let mut query = query_for(b"\x03nas\x07example\x04test\x00", RecordType::A);
    query[11] = 1; // ARCOUNT
    query.push(0); // root owner
    query.extend_from_slice(&41u16.to_be_bytes());
    query.extend_from_slice(&1232u16.to_be_bytes());
    query.extend_from_slice(&[0, 0, 0, 0]);
    let len = u16::try_from(value.len() + 4).unwrap();
    query.extend_from_slice(&len.to_be_bytes());
    query.extend_from_slice(&8u16.to_be_bytes());
    query.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
    query.extend_from_slice(value);
    query
}

fn trusting(sender: &str) -> DnsService {
    DnsService::new().built_with(Settings {
        subnets: tadoru_core::SubnetPolicy::new(
            None,
            true,
            vec![dns_proto::IpNet::parse(sender).expect("a range")],
        ),
        ..zoned_settings()
    })
}

async fn answer(service: &DnsService, query: &[u8]) -> Message<'static> {
    let mut out = Vec::new();
    let response = service
        .handle(query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(response, Response::Answered);
    Message::parse(&out).expect("an answer").into_owned()
}

/// An option from an untrusted sender is read and not used: the query is answered, and
/// the answer mirrors the option with SCOPE 0, which says it covers every client.
#[tokio::test]
async fn an_untrusted_option_is_answered_with_scope_zero() {
    let service = trusting("10.0.0.5");
    let reply = answer(&service, &carrying(&[0, 1, 24, 0, 198, 51, 100])).await;
    assert_eq!(reply.rcode(), Rcode::NOERROR);
    let mirrored = reply
        .edns
        .as_ref()
        .and_then(Edns::client_subnet)
        .expect("the answer mirrors the option")
        .unwrap();
    assert_eq!(
        mirrored.address(),
        "198.51.100.0".parse::<std::net::IpAddr>().unwrap()
    );
    assert_eq!((mirrored.source(), mirrored.scope()), (24, 0));
}

/// A trusted sender's option is answered the same way, because this server tailored
/// nothing for it yet.
#[tokio::test]
async fn a_trusted_option_is_mirrored_too() {
    let service = trusting("192.0.2.1");
    let reply = answer(&service, &carrying(&[0, 1, 24, 0, 198, 51, 100])).await;
    let mirrored = reply.edns.as_ref().and_then(Edns::client_subnet);
    assert!(matches!(mirrored, Some(Ok(option)) if option.scope() == 0));
}

/// No option in means no option out.
#[tokio::test]
async fn no_option_in_means_none_out() {
    let service = trusting("192.0.2.1");
    let mut query = carrying(&[]);
    // An OPT record with no option at all: drop the option header just written.
    query.truncate(query.len() - 4);
    let rdlength = query.len() - 2;
    query[rdlength] = 0;
    query[rdlength + 1] = 0;
    let reply = answer(&service, &query).await;
    assert!(reply.edns.is_some());
    assert!(reply.edns.as_ref().and_then(Edns::client_subnet).is_none());
}

/// An option this server cannot read is FORMERR, and so is a query whose SCOPE is not
/// zero (RFC 7871 section 6). SOURCE 0 is a legal query and is answered.
#[tokio::test]
async fn a_malformed_option_is_formerr() {
    let service = trusting("192.0.2.1");
    for value in [
        &[0, 1, 20, 0, 198, 51, 15][..],
        &[0, 1, 24, 0, 198, 51][..],
        &[0, 3, 0, 0][..],
        &[0, 1, 24, 16, 198, 51, 100][..],
    ] {
        let reply = answer(&service, &carrying(value)).await;
        assert_eq!(reply.rcode(), Rcode::FORMERR, "{value:?}");
    }
    let zero = answer(&service, &carrying(&[0, 1, 0, 0])).await;
    assert_eq!(zero.rcode(), Rcode::NOERROR, "SOURCE 0 is not refused");
}
