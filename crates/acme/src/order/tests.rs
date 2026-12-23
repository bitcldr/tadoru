#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use serde_json::Value;

const DIRECTORY: &str = "https://ca.test/dir";

fn plan() -> Plan {
    Plan {
        directory: DIRECTORY.to_owned(),
        names: vec!["dns.example.net".to_owned()],
        contact: vec!["mailto:admin@example.net".to_owned()],
        challenge: ChallengeKind::Http01,
        replaces: None,
        dns01_skip: Vec::new(),
    }
}

fn keys() -> (AccountKey, CertificateKey) {
    (
        AccountKey::generate().unwrap().0,
        CertificateKey::generate().unwrap().0,
    )
}

/// An answer with this status and body, a fresh nonce, and no other header.
fn answer(status: u16, body: Value) -> Answer {
    Answer {
        status,
        nonce: Some(format!("nonce-{status}-{}", body.to_string().len())),
        location: None,
        retry_after: None,
        body: body.to_string().into_bytes(),
    }
}

fn located(mut answer: Answer, location: &str) -> Answer {
    answer.location = Some(location.to_owned());
    answer
}

fn directory() -> Answer {
    let mut answer = answer(
        200,
        serde_json::json!({
            "newNonce": "https://ca.test/nonce",
            "newAccount": "https://ca.test/account",
            "newOrder": "https://ca.test/order",
            "meta": { "termsOfService": "https://ca.test/terms" },
        }),
    );
    answer.nonce = None;
    answer
}

fn order_object(status: &str) -> Value {
    serde_json::json!({
        "status": status,
        "identifiers": [{ "type": "dns", "value": "dns.example.net" }],
        "authorizations": ["https://ca.test/authz/1"],
        "finalize": "https://ca.test/order/1/finalize",
        "certificate": "https://ca.test/cert/1",
    })
}

fn authorization(status: &str) -> Value {
    serde_json::json!({
        "status": status,
        "identifier": { "type": "dns", "value": "dns.example.net" },
        "challenges": [
            { "type": "tls-alpn-01", "url": "https://ca.test/chall/2", "token": "other" },
            { "type": "http-01", "url": "https://ca.test/chall/1", "token": "token_1-A" },
        ],
    })
}

fn decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let (mut bits, mut count, mut out) = (0u32, 0, Vec::new());
    for byte in text.bytes() {
        bits = (bits << 6) | ALPHABET.iter().position(|letter| *letter == byte).unwrap() as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// The URL, the protected header and the payload of a signed request.
fn opened(request: &Request) -> (String, Value, Vec<u8>) {
    assert_eq!(request.method, Method::Post);
    let body: Value = serde_json::from_str(request.body.as_ref().unwrap()).unwrap();
    let header = serde_json::from_slice(&decode(body["protected"].as_str().unwrap())).unwrap();
    (
        request.url.clone(),
        header,
        decode(body["payload"].as_str().unwrap()),
    )
}

fn sent(step: Step) -> Request {
    match step {
        Step::Send(request) => request,
        other => panic!("expected a request, got {other:?}"),
    }
}

/// An order that already holds an account, at the point where it reads its authorization.
fn at_authorization<'a>(order: &mut Order<'a>) -> Request {
    assert_eq!(sent(order.start()).method, Method::Get);
    assert_eq!(sent(order.step(&directory())).method, Method::Head);
    sent(order.step(&answer(200, Value::Null)));
    sent(order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1")));
    sent(order.step(&located(
        answer(201, order_object("pending")),
        "https://ca.test/order/1",
    )))
}

/// An order whose answer to the new order is `object`, at the point where it reads its first
/// authorization, or at what the machine does instead.
fn at_order(order: &mut Order<'_>, object: Value) -> Step {
    assert_eq!(sent(order.start()).method, Method::Get);
    assert_eq!(sent(order.step(&directory())).method, Method::Head);
    sent(order.step(&answer(200, Value::Null)));
    sent(order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1")));
    order.step(&located(answer(201, object), "https://ca.test/order/1"))
}

/// An order of two names and `authorizations`, for `dns.example.net` and `doh.example.net`.
fn two_names(status: &str, authorizations: &[&str]) -> Value {
    let mut object = order_object(status);
    object["identifiers"] = serde_json::json!([
        { "type": "dns", "value": "doh.example.net" },
        { "type": "dns", "value": "DNS.example.net" },
    ]);
    object["authorizations"] = serde_json::json!(authorizations);
    object
}

/// The plan of `dns.example.net` and `doh.example.net`.
fn two_planned() -> Plan {
    Plan {
        names: vec!["dns.example.net".to_owned(), "doh.example.net".to_owned()],
        ..plan()
    }
}

/// The authorization of `name` at `status`, with an HTTP-01 challenge at `chall/<name>`.
fn authorization_of(name: &str, status: &str) -> Value {
    serde_json::json!({
        "status": status,
        "identifier": { "type": "dns", "value": name },
        "challenges": [
            { "type": "http-01", "url": format!("https://ca.test/chall/{name}"), "token": "t" },
        ],
    })
}

/// An order may hold more authorizations than names, two of them for one name (RFC 8555
/// section 7.1.3). The machine reads every one, and finalizes once each name has one.
#[test]
fn an_order_with_more_authorizations_than_names_reads_every_one() {
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(two_planned(), &account_key, &certificate_key);
    let three = [
        "https://ca.test/authz/1",
        "https://ca.test/authz/2",
        "https://ca.test/authz/3",
    ];
    let read = sent(at_order(&mut order, two_names("pending", &three)));
    assert_eq!(read.url, three[0]);
    for (at, name) in ["dns.example.net", "dns.example.net"].iter().enumerate() {
        let next = sent(order.step(&answer(200, authorization_of(name, "valid"))));
        assert_eq!(next.url, three[at + 1]);
    }
    let poll = sent(order.step(&answer(200, authorization_of("doh.example.net", "valid"))));
    assert_eq!(poll.url, "https://ca.test/order/1");
    let finalize = sent(order.step(&answer(200, two_names("ready", &three))));
    let (url, _, payload) = opened(&finalize);
    assert_eq!(url, "https://ca.test/order/1/finalize");
    let csr = decode(
        serde_json::from_slice::<Value>(&payload).unwrap()["csr"]
            .as_str()
            .unwrap(),
    );
    assert!(csr.windows(15).any(|window| window == b"doh.example.net"));
}

/// The order names the identifiers of the plan, in any case, and an order without them is
/// refused. Every name needs an authorization before the finalize, and the problem names the
/// one without. A new order that is ready at once has its authorizations read first.
#[test]
fn an_order_holds_the_names_of_the_plan() {
    let (account_key, certificate_key) = keys();
    let one = ["https://ca.test/authz/1"];
    for (identifiers, says) in [
        (
            serde_json::json!([{ "type": "dns", "value": "hunter2.example.net" }]),
            "is for other names than this server asked for, which are dns.example.net",
        ),
        (serde_json::json!([]), "names no identifiers"),
    ] {
        let mut order = Order::new(two_planned(), &account_key, &certificate_key);
        let mut object = two_names("pending", &one);
        object["identifiers"] = identifiers;
        let Step::Failed(problem) = at_order(&mut order, object) else {
            panic!("{says}: the order is refused");
        };
        assert!(problem.detail().contains(says), "{}", problem.detail());
        // The names of the order are text of the authority.
        assert!(
            !problem.detail().contains("hunter2"),
            "{}",
            problem.detail()
        );
    }
    let mut order = Order::new(two_planned(), &account_key, &certificate_key);
    let mut object = two_names("pending", &one);
    object.as_object_mut().unwrap().remove("identifiers");
    assert!(matches!(at_order(&mut order, object), Step::Failed(_)));

    // Two authorizations for one name leave the other without one.
    let mut order = Order::new(two_planned(), &account_key, &certificate_key);
    let two = ["https://ca.test/authz/1", "https://ca.test/authz/2"];
    sent(at_order(&mut order, two_names("pending", &two)));
    sent(order.step(&answer(200, authorization_of("dns.example.net", "valid"))));
    let poll = sent(order.step(&answer(200, authorization_of("DNS.example.net", "valid"))));
    assert_eq!(poll.url, "https://ca.test/order/1");
    let Step::Failed(problem) = order.step(&answer(200, two_names("ready", &two))) else {
        panic!("a name without an authorization is not finalized");
    };
    assert_eq!(problem.step, "finalize");
    assert!(
        problem
            .detail()
            .contains("no authorization of it is for doh.example.net"),
        "{}",
        problem.detail()
    );

    // A new order that is ready at once reads its authorization before the finalize.
    let mut order = Order::new(plan(), &account_key, &certificate_key);
    let read = sent(at_order(&mut order, order_object("ready")));
    assert_eq!(read.url, "https://ca.test/authz/1");
    let poll = sent(order.step(&answer(200, authorization("valid"))));
    assert_eq!(poll.url, "https://ca.test/order/1");
    let finalize = sent(order.step(&answer(200, order_object("ready"))));
    assert_eq!(finalize.url, "https://ca.test/order/1/finalize");

    // An authorization that names another name when it is read again ends the order.
    let mut order = Order::new(two_planned(), &account_key, &certificate_key);
    sent(at_order(&mut order, two_names("pending", &one)));
    let Step::Respond { .. } =
        order.step(&answer(200, authorization_of("dns.example.net", "pending")))
    else {
        panic!("the pending authorization is answered");
    };
    let Step::Wait { .. } = order.step(&answer(200, serde_json::json!({ "status": "processing" })))
    else {
        panic!("the authorization is polled");
    };
    let Step::Failed(problem) =
        order.step(&answer(200, authorization_of("doh.example.net", "valid")))
    else {
        panic!("an authorization does not change its name");
    };
    assert!(
        problem.detail().contains("is now for doh.example.net"),
        "{}",
        problem.detail()
    );
}

/// A whole order of HTTP-01 against canned answers: directory, nonce, account lookup, a new
/// account, the order, the authorization, the challenge, finalize, a poll, and the download.
#[test]
fn a_whole_order_issues_a_certificate() {
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(plan(), &account_key, &certificate_key);

    let first = sent(order.start());
    assert_eq!((first.method, first.url.as_str()), (Method::Get, DIRECTORY));
    let nonce = sent(order.step(&directory()));
    assert_eq!(
        (nonce.method, nonce.url.as_str()),
        (Method::Head, "https://ca.test/nonce")
    );

    let lookup = sent(order.step(&answer(200, Value::Null)));
    let (url, header, payload) = opened(&lookup);
    assert_eq!(url, "https://ca.test/account");
    assert!(header.get("jwk").is_some() && header.get("kid").is_none());
    assert_eq!(
        serde_json::from_slice::<Value>(&payload).unwrap()["onlyReturnExisting"],
        true
    );

    let missing = answer(
        400,
        serde_json::json!({ "type": ACCOUNT_DOES_NOT_EXIST, "detail": "no account" }),
    );
    let create = sent(order.step(&missing));
    let (_, header, payload) = opened(&create);
    assert_eq!(
        header["nonce"],
        missing.nonce.clone().unwrap(),
        "the nonce of the error"
    );
    let payload: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(payload["termsOfServiceAgreed"], true);
    assert_eq!(payload["contact"][0], "mailto:admin@example.net");

    let new_order = sent(order.step(&located(answer(201, Value::Null), "https://ca.test/acct/1")));
    let (url, header, payload) = opened(&new_order);
    assert_eq!(url, "https://ca.test/order");
    assert_eq!(header["kid"], "https://ca.test/acct/1");
    let payload: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(payload["identifiers"][0]["value"], "dns.example.net");
    assert!(payload.get("replaces").is_none());

    let read = sent(order.step(&located(
        answer(201, order_object("pending")),
        "https://ca.test/order/1",
    )));
    let (url, _, payload) = opened(&read);
    assert_eq!(
        (url.as_str(), payload.len()),
        ("https://ca.test/authz/1", 0),
        "POST-as-GET"
    );

    let Step::Respond { challenge, then } = order.step(&answer(200, authorization("pending")))
    else {
        panic!("the pending authorization asks for a response");
    };
    assert_eq!(challenge.kind, ChallengeKind::Http01);
    assert_eq!(challenge.name, "dns.example.net");
    assert_eq!(challenge.token, "token_1-A");
    assert_eq!(
        challenge.key_authorization,
        account_key.key_authorization("token_1-A")
    );
    let (url, _, payload) = opened(&then);
    assert_eq!(
        (url.as_str(), payload.as_slice()),
        ("https://ca.test/chall/1", &b"{}"[..])
    );

    let Step::Wait { until, then } =
        order.step(&answer(200, serde_json::json!({ "status": "processing" })))
    else {
        panic!("the challenge started, so the authorization is polled");
    };
    assert_eq!(until, Duration::from_secs(2));
    assert_eq!(then.url, "https://ca.test/authz/1");

    let poll = sent(order.step(&answer(200, authorization("valid"))));
    assert_eq!(poll.url, "https://ca.test/order/1");

    let finalize = sent(order.step(&answer(200, order_object("ready"))));
    let (url, _, payload) = opened(&finalize);
    assert_eq!(url, "https://ca.test/order/1/finalize");
    let csr = decode(
        serde_json::from_slice::<Value>(&payload).unwrap()["csr"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(csr.first(), Some(&0x30), "a DER SEQUENCE");

    let mut processing = answer(200, order_object("processing"));
    processing.retry_after = Some(Duration::from_secs(600));
    let Step::Wait { until, then } = order.step(&processing) else {
        panic!("a processing order is polled");
    };
    assert_eq!(
        until, MAX_POLL_WAIT,
        "a Retry-After past a minute counts as a minute"
    );
    assert_eq!(then.url, "https://ca.test/order/1");

    let download = sent(order.step(&answer(200, order_object("valid"))));
    assert_eq!(download.url, "https://ca.test/cert/1");

    let mut chain = answer(200, Value::Null);
    chain.body = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_vec();
    let Step::Issued(issued) = order.step(&chain) else {
        panic!("the chain ends the order");
    };
    assert_eq!(issued.order, "https://ca.test/order/1");
    assert_eq!(issued.account, "https://ca.test/acct/1");
    assert_eq!(issued.chain, chain.body);
    assert!(
        matches!(order.step(&chain), Step::Failed(_)),
        "an ended order stays ended"
    );
}

/// Each move of RFC 8555 section 7.1.6 that the RFC allows, and none that it does not.
#[test]
fn the_status_moves_follow_rfc_8555() {
    use OrderStatus as O;
    let all = [O::Pending, O::Ready, O::Processing, O::Valid, O::Invalid];
    let allowed = [
        (O::Pending, O::Ready),
        (O::Pending, O::Invalid),
        (O::Ready, O::Processing),
        (O::Ready, O::Valid),
        (O::Ready, O::Invalid),
        (O::Processing, O::Valid),
        (O::Processing, O::Invalid),
    ];
    for from in all {
        for to in all {
            let expected = from == to || allowed.contains(&(from, to));
            assert_eq!(from.may_become(to), expected, "order {from:?} to {to:?}");
        }
    }
    use AuthorizationStatus as A;
    let all = [
        A::Pending,
        A::Valid,
        A::Invalid,
        A::Deactivated,
        A::Expired,
        A::Revoked,
    ];
    let allowed = [
        (A::Pending, A::Valid),
        (A::Pending, A::Invalid),
        (A::Valid, A::Deactivated),
        (A::Valid, A::Expired),
        (A::Valid, A::Revoked),
    ];
    for from in all {
        for to in all {
            let expected = from == to || allowed.contains(&(from, to));
            assert_eq!(
                from.may_become(to),
                expected,
                "authorization {from:?} to {to:?}"
            );
        }
    }
}

/// An order that was ready and then reads pending moved back, which the RFC does not allow,
/// so the order ends. An authorization that was valid and then reads pending ends it too.
#[test]
fn a_forbidden_move_ends_the_order() {
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(plan(), &account_key, &certificate_key);
    at_authorization(&mut order);
    sent(order.step(&answer(200, authorization("valid"))));
    sent(order.step(&answer(200, order_object("ready"))));
    let Step::Failed(problem) = order.step(&answer(200, order_object("pending"))) else {
        panic!("ready to pending is not a move");
    };
    assert!(problem.is_client());
    assert!(
        problem.detail().contains("Ready to Pending"),
        "{}",
        problem.detail()
    );

    let mut order = Order::new(plan(), &account_key, &certificate_key);
    at_authorization(&mut order);
    let Step::Respond { .. } = order.step(&answer(200, authorization("pending"))) else {
        panic!("a response");
    };
    let Step::Wait { .. } = order.step(&answer(200, Value::Null)) else {
        panic!("a poll");
    };
    assert!(matches!(
        order.step(&answer(200, authorization("valid"))),
        Step::Send(_)
    ));

    let mut order = Order::new(plan(), &account_key, &certificate_key);
    at_authorization(&mut order);
    let Step::Respond { .. } = order.step(&answer(200, authorization("pending"))) else {
        panic!("a response");
    };
    order.step(&answer(200, Value::Null));
    let Step::Failed(problem) = order.step(&answer(200, authorization("revoked"))) else {
        panic!("pending to revoked is not a move");
    };
    assert!(
        problem.detail().contains("Pending to Revoked"),
        "{}",
        problem.detail()
    );
}

/// A problem shows its step and a category alone, in its `Display` and its `Debug`, whatever
/// the authority sends: the detail of each document holds a sentinel, and the type of this
/// client, a status written as a type and a document with no type read as unknown. Breaks: the
/// arm of a status read from the type; the filter of the known types; a derived `Debug`.
#[test]
fn a_problem_shows_its_step_and_a_category_alone() {
    let document = |kind: Option<&str>| ProblemDocument {
        kind: kind.map(str::to_owned),
        detail: Some(String::from("hunter2 at https://user:hunter2@ca.test/x")),
    };
    let unknown = "a problem that this server does not know";
    let cases = [
        (
            Problem::authority(
                "order",
                document(Some("urn:ietf:params:acme:error:rateLimited")),
                None,
            ),
            String::from("the order step failed with the problem rateLimited of the authority"),
        ),
        (
            Problem::authority(
                "order",
                document(Some("urn:ietf:params:acme:error:hunter2")),
                None,
            ),
            format!("the order step failed with {unknown}"),
        ),
        (
            Problem::authority("order", document(Some("urn:example:hunter2")), None),
            format!("the order step failed with {unknown}"),
        ),
        (
            Problem::authority("order", document(Some("tadoru:acme:client")), None),
            format!("the order step failed with {unknown}"),
        ),
        (
            Problem::authority("order", document(Some("http:403")), None),
            format!("the order step failed with {unknown}"),
        ),
        (
            Problem::authority("order", document(Some("http:12345678901234567890")), None),
            format!("the order step failed with {unknown}"),
        ),
        (
            Problem::authority("order", document(None), None),
            format!("the order step failed with {unknown}"),
        ),
        (
            Problem::status("directory", 403, None),
            String::from("the directory step failed with HTTP 403 and no problem document"),
        ),
        (
            Problem::client("order", "the order is invalid"),
            String::from("the order step failed: the order is invalid"),
        ),
    ];
    for (problem, said) in &cases {
        assert_eq!(&problem.to_string(), said);
        let debug = format!("{problem:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(debug.starts_with("Problem { step: "), "{debug}");
    }
    assert_eq!(
        format!("{:?}", Problem::status("directory", 403, None)),
        "Problem { step: \"directory\", category: \"HTTP 403 and no problem document\", \
         retry_after: None, .. }"
    );
    // An answer that holds no document has the status of the answer, not of its body.
    let problem = problem_of("order", &answer(403, serde_json::json!("http:200")));
    assert_eq!(
        problem.to_string(),
        "the order step failed with HTTP 403 and no problem document"
    );
}

/// An invalid challenge, authorization or order whose error names no type is a problem of the
/// authority, never one of this client, so its detail stays out of both forms. Break: an error
/// with no type read as a problem of this client.
#[test]
fn an_error_with_no_type_is_the_authoritys() {
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(plan(), &account_key, &certificate_key);
    at_authorization(&mut order);
    order.step(&answer(200, authorization("pending")));
    order.step(&answer(200, Value::Null));
    let mut invalid = authorization("invalid");
    invalid["challenges"][1]["error"] = serde_json::json!({ "detail": "hunter2" });
    let Step::Failed(problem) = order.step(&answer(200, invalid)) else {
        panic!("an invalid authorization ends the order");
    };
    assert!(!problem.is_client());
    assert_eq!(problem.kind(), Some("about:blank"));
    for shown in [problem.to_string(), format!("{problem:?}")] {
        assert!(!shown.contains("hunter2"), "{shown}");
    }
    // With no error at all, the words are the client's, and name the name of the plan.
    let mut order = Order::new(plan(), &account_key, &certificate_key);
    at_authorization(&mut order);
    order.step(&answer(200, authorization("pending")));
    order.step(&answer(200, Value::Null));
    let Step::Failed(problem) = order.step(&answer(200, authorization("invalid"))) else {
        panic!("an invalid authorization ends the order");
    };
    assert!(problem.is_client());
    assert!(problem.to_string().contains("dns.example.net"), "{problem}");
}

/// An invalid authorization ends the order with the error of its challenge.
#[test]
fn an_invalid_authorization_names_the_error_of_its_challenge() {
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(plan(), &account_key, &certificate_key);
    at_authorization(&mut order);
    order.step(&answer(200, authorization("pending")));
    order.step(&answer(200, Value::Null));
    let mut invalid = authorization("invalid");
    invalid["challenges"][1]["error"] = serde_json::json!({
        "type": "urn:ietf:params:acme:error:connection",
        "detail": "port 80 timed out",
    });
    let Step::Failed(problem) = order.step(&answer(200, invalid)) else {
        panic!("an invalid authorization ends the order");
    };
    assert_eq!(
        problem.kind(),
        Some("urn:ietf:params:acme:error:connection")
    );
    assert_eq!(problem.detail(), "port 80 timed out");
    assert_eq!(problem.step, "authorization");
}

/// A `badNonce` answer sends the same request again with its own nonce, three times. The
/// fourth ends the order.
#[test]
fn a_bad_nonce_is_sent_again_three_times() {
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(plan(), &account_key, &certificate_key);
    let read = at_authorization(&mut order);
    let (url, _, payload) = opened(&read);
    for attempt in 0..3 {
        let mut bad = answer(400, serde_json::json!({ "type": BAD_NONCE }));
        bad.nonce = Some(format!("fresh-{attempt}"));
        let again = sent(order.step(&bad));
        let (again_url, header, again_payload) = opened(&again);
        assert_eq!((again_url, again_payload), (url.clone(), payload.clone()));
        assert_eq!(header["nonce"], format!("fresh-{attempt}"));
    }
    let Step::Failed(problem) = order.step(&answer(400, serde_json::json!({ "type": BAD_NONCE })))
    else {
        panic!("the fourth badNonce ends the order");
    };
    assert_eq!(problem.kind(), Some(BAD_NONCE));
}

/// A rate limit ends the order with its `Retry-After`, which the task waits out.
#[test]
fn a_rate_limit_carries_its_retry_after() {
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(plan(), &account_key, &certificate_key);
    order.start();
    order.step(&directory());
    order.step(&answer(200, Value::Null));
    order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1"));
    let mut limited = answer(
        429,
        serde_json::json!({ "type": Problem::RATE_LIMITED, "detail": "too many certificates" }),
    );
    limited.retry_after = Some(Duration::from_secs(3600));
    let Step::Failed(problem) = order.step(&limited) else {
        panic!("a rate limit ends the order");
    };
    assert_eq!(problem.kind(), Some(Problem::RATE_LIMITED));
    assert_eq!(problem.retry_after, Some(Duration::from_secs(3600)));
    assert_eq!(problem.step, "order");
}

/// An order that replaces a certificate names it, as RFC 9773 section 5 asks.
#[test]
fn a_renewal_names_what_it_replaces() {
    let (account_key, certificate_key) = keys();
    let plan = Plan {
        replaces: Some("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".to_owned()),
        ..plan()
    };
    let mut order = Order::new(plan, &account_key, &certificate_key);
    order.start();
    order.step(&directory());
    order.step(&answer(200, Value::Null));
    let new_order = sent(order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1")));
    let (_, _, payload) = opened(&new_order);
    let payload: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(payload["replaces"], "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");
}

/// The refusals: external account binding, a token that is not base64url, an authorization
/// for a name the order did not ask for, and a directory that does not read.
#[test]
fn what_the_machine_refuses() {
    let (account_key, certificate_key) = keys();

    let mut order = Order::new(plan(), &account_key, &certificate_key);
    order.start();
    let mut binding = directory();
    let mut body: Value = serde_json::from_slice(&binding.body).unwrap();
    body["meta"]["externalAccountRequired"] = Value::Bool(true);
    binding.body = body.to_string().into_bytes();
    let Step::Failed(problem) = order.step(&binding) else {
        panic!("external account binding is not built");
    };
    assert!(
        problem.detail().contains("external account binding"),
        "{}",
        problem.detail()
    );

    for (field, value) in [
        ("token", serde_json::json!("../../etc/passwd")),
        ("token", serde_json::json!("")),
    ] {
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        let mut object = authorization("pending");
        object["challenges"][1][field] = value;
        let Step::Failed(problem) = order.step(&answer(200, object)) else {
            panic!("a token that is not base64url");
        };
        assert!(
            problem.detail().contains("base64url"),
            "{}",
            problem.detail()
        );
    }

    for status in ["pending", "valid"] {
        let mut order = Order::new(plan(), &account_key, &certificate_key);
        at_authorization(&mut order);
        let mut object = authorization(status);
        object["identifier"]["value"] = serde_json::json!("other.example.net");
        let Step::Failed(problem) = order.step(&answer(200, object)) else {
            panic!("a {status} authorization for a name the order did not ask for");
        };
        assert!(
            problem.detail().contains("did not ask for"),
            "{}",
            problem.detail()
        );
    }

    // A second start forgets the first attempt: it reads the directory, then a nonce again.
    let mut order = Order::new(plan(), &account_key, &certificate_key);
    at_authorization(&mut order);
    assert_eq!(sent(order.start()).method, Method::Get);
    assert_eq!(sent(order.step(&directory())).method, Method::Head);

    let mut order = Order::new(plan(), &account_key, &certificate_key);
    order.start();
    let mut broken = directory();
    broken.body = b"not json".to_vec();
    assert!(matches!(order.step(&broken), Step::Failed(_)));
}

/// The plan of a DNS-01 order for `names`.
fn dns01_plan(names: &[&str]) -> Plan {
    Plan {
        names: names.iter().map(|name| (*name).to_owned()).collect(),
        challenge: ChallengeKind::Dns01,
        ..plan()
    }
}

/// An authorization of `example.net`, or of its wildcard, with an HTTP-01 challenge and a
/// DNS-01 one at `chall/<at>`.
fn dns01_authorization(status: &str, wildcard: bool, at: u8) -> Value {
    serde_json::json!({
        "status": status,
        "identifier": { "type": "dns", "value": "example.net" },
        "wildcard": wildcard,
        "challenges": [
            { "type": "http-01", "url": format!("https://ca.test/chall/h{at}"), "token": "h" },
            {
                "type": "dns-01",
                "url": format!("https://ca.test/chall/{at}"),
                "token": format!("token_{at}"),
            },
        ],
    })
}

/// An order of two authorizations, `authz/1` and `authz/2`.
fn two_authorizations(status: &str) -> Value {
    let mut object = order_for(&["example.net", "*.example.net"]);
    object["status"] = serde_json::json!(status);
    object["authorizations"] =
        serde_json::json!(["https://ca.test/authz/1", "https://ca.test/authz/2"]);
    object
}

/// A pending order of one authorization, `authz/1`, for the identifiers `names`.
fn order_for(names: &[&str]) -> Value {
    let mut object = order_object("pending");
    object["identifiers"] = names
        .iter()
        .map(|name| serde_json::json!({ "type": "dns", "value": name }))
        .collect();
    object
}

/// An order of two authorizations at the point where it reads the first.
fn at_two_authorizations(order: &mut Order<'_>) -> Request {
    assert_eq!(sent(order.start()).method, Method::Get);
    assert_eq!(sent(order.step(&directory())).method, Method::Head);
    sent(order.step(&answer(200, Value::Null)));
    sent(order.step(&located(answer(200, Value::Null), "https://ca.test/acct/1")));
    sent(order.step(&located(
        answer(201, two_authorizations("pending")),
        "https://ca.test/order/1",
    )))
}

/// DNS-01 reads every authorization first, publishes every record at once, and then asks for
/// each check in turn. A name and its wildcard share one record name with a value each, and the
/// wildcard keeps its `*.` in the challenge and in the CSR. A pending authorization after the
/// publish is polled rather than answered again.
#[test]
fn a_dns01_order_publishes_every_record_before_any_check() {
    let (account_key, certificate_key) = keys();
    let plan = dns01_plan(&["example.net", "*.example.net"]);
    let mut order = Order::new(plan, &account_key, &certificate_key);
    assert_eq!(
        at_two_authorizations(&mut order).url,
        "https://ca.test/authz/1"
    );
    let next = sent(order.step(&answer(200, dns01_authorization("pending", false, 1))));
    assert_eq!(next.url, "https://ca.test/authz/2", "read before any check");
    let Step::Publish { challenges, then } =
        order.step(&answer(200, dns01_authorization("pending", true, 2)))
    else {
        panic!("every pending authorization is read, so the records go out");
    };
    let names: Vec<&str> = challenges.iter().map(|one| one.name.as_str()).collect();
    assert_eq!(names, ["example.net", "*.example.net"]);
    assert!(
        challenges
            .iter()
            .all(|one| one.kind == ChallengeKind::Dns01)
    );
    let records: Vec<Dns01Record> = challenges
        .iter()
        .map(|one| dns01_record(&one.name, &one.key_authorization))
        .collect();
    assert_eq!(records[0].owner, "_acme-challenge.example.net");
    assert_eq!(records[1].owner, records[0].owner, "one record name");
    assert_ne!(records[1].value, records[0].value, "a value each");
    let (url, _, payload) = opened(&then);
    assert_eq!(
        (url.as_str(), payload.as_slice()),
        ("https://ca.test/chall/1", &b"{}"[..])
    );

    let second = sent(order.step(&answer(200, serde_json::json!({ "status": "pending" }))));
    let (url, _, payload) = opened(&second);
    assert_eq!(
        (url.as_str(), payload.as_slice()),
        ("https://ca.test/chall/2", &b"{}"[..])
    );
    let Step::Wait { then, .. } =
        order.step(&answer(200, serde_json::json!({ "status": "processing" })))
    else {
        panic!("after the last check, the authorizations are polled");
    };
    assert_eq!(then.url, "https://ca.test/authz/1");
    let next = sent(order.step(&answer(200, dns01_authorization("valid", false, 1))));
    assert_eq!(next.url, "https://ca.test/authz/2");
    let Step::Wait { then, .. } = order.step(&answer(200, dns01_authorization("pending", true, 2)))
    else {
        panic!("a pending authorization after the publish is polled");
    };
    assert_eq!(then.url, "https://ca.test/authz/2");
    let poll = sent(order.step(&answer(200, dns01_authorization("valid", true, 2))));
    assert_eq!(poll.url, "https://ca.test/order/1");

    let finalize = sent(order.step(&answer(200, two_authorizations("ready"))));
    let (url, _, payload) = opened(&finalize);
    assert_eq!(url, "https://ca.test/order/1/finalize");
    let csr = decode(
        serde_json::from_slice::<Value>(&payload).unwrap()["csr"]
            .as_str()
            .unwrap(),
    );
    assert!(csr.windows(13).any(|window| window == b"*.example.net"));
}

/// An authorization that is valid already publishes nothing, and an order whose authorizations
/// are all valid goes to the order without a publish.
#[test]
fn a_dns01_order_publishes_the_pending_authorizations_alone() {
    let (account_key, certificate_key) = keys();
    let plan = dns01_plan(&["example.net", "*.example.net"]);
    let mut order = Order::new(plan.clone(), &account_key, &certificate_key);
    at_two_authorizations(&mut order);
    sent(order.step(&answer(200, dns01_authorization("valid", false, 1))));
    let Step::Publish { challenges, then } =
        order.step(&answer(200, dns01_authorization("pending", true, 2)))
    else {
        panic!("the pending one is published");
    };
    assert_eq!(challenges.len(), 1);
    assert_eq!(challenges[0].name, "*.example.net");
    assert_eq!(then.url, "https://ca.test/chall/2");

    let mut order = Order::new(plan, &account_key, &certificate_key);
    at_two_authorizations(&mut order);
    sent(order.step(&answer(200, dns01_authorization("valid", false, 1))));
    let poll = sent(order.step(&answer(200, dns01_authorization("valid", true, 2))));
    assert_eq!(poll.url, "https://ca.test/order/1");
}

/// An authorization of a wildcard is matched to the `*.` name of the plan, so a plan without
/// the wildcard refuses it, and one with the wildcard alone refuses the name below it.
#[test]
fn a_wildcard_authorization_matches_the_wildcard_of_the_plan() {
    let (account_key, certificate_key) = keys();
    for (names, wildcard) in [
        (&["example.net"][..], true),
        (&["*.example.net"][..], false),
    ] {
        let mut order = Order::new(dns01_plan(names), &account_key, &certificate_key);
        sent(at_order(&mut order, order_for(names)));
        let Step::Failed(problem) =
            order.step(&answer(200, dns01_authorization("pending", wildcard, 1)))
        else {
            panic!("{names:?}: the authorization is not one the order asked for");
        };
        assert!(
            problem
                .detail()
                .contains("a name that the order did not ask for"),
            "{names:?}: {}",
            problem.detail()
        );
    }
}

/// A DNS-01 order of a name and its wildcard at its publish, with the request of the first check.
fn published(order: &mut Order<'_>) -> Request {
    at_two_authorizations(order);
    sent(order.step(&answer(200, dns01_authorization("pending", false, 1))));
    let Step::Publish { then, .. } =
        order.step(&answer(200, dns01_authorization("pending", true, 2)))
    else {
        panic!("both are pending, so the records go out");
    };
    then
}

/// A check that the authority calls invalid in its answer ends the order with its error, the
/// first as the last, and no later check is asked for.
#[test]
fn an_invalid_check_ends_a_dns01_order() {
    let (account_key, certificate_key) = keys();
    let invalid = serde_json::json!({
        "status": "invalid",
        "error": { "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": "no TXT" },
    });
    let plan = dns01_plan(&["example.net", "*.example.net"]);
    let mut order = Order::new(plan.clone(), &account_key, &certificate_key);
    published(&mut order);
    let Step::Failed(problem) = order.step(&answer(200, invalid.clone())) else {
        panic!("the first check is invalid, so the second is not asked for");
    };
    assert_eq!(
        (
            problem.step,
            problem.kind().unwrap_or_default(),
            problem.detail()
        ),
        (
            "challenge",
            "urn:ietf:params:acme:error:incorrectResponse",
            "no TXT"
        )
    );
    let mut order = Order::new(plan, &account_key, &certificate_key);
    published(&mut order);
    sent(order.step(&answer(200, serde_json::json!({ "status": "pending" }))));
    let Step::Failed(problem) = order.step(&answer(200, invalid)) else {
        panic!("the last check is invalid, so nothing is polled");
    };
    assert_eq!(problem.detail(), "no TXT");
}

/// The first poll after the checks waits for the longest `Retry-After` of their answers, at
/// most a minute.
#[test]
fn the_first_poll_waits_for_the_longest_retry_after_of_the_checks() {
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(
        dns01_plan(&["example.net", "*.example.net"]),
        &account_key,
        &certificate_key,
    );
    published(&mut order);
    let mut first = answer(200, serde_json::json!({ "status": "pending" }));
    first.retry_after = Some(Duration::from_secs(30));
    sent(order.step(&first));
    let Step::Wait { until, .. } =
        order.step(&answer(200, serde_json::json!({ "status": "pending" })))
    else {
        panic!("the authorizations are polled");
    };
    assert_eq!(until, Duration::from_secs(30));
}

/// A pending authorization that offers no DNS-01 challenge ends the order, and so does one that
/// turns invalid after the publish, with the error of its DNS-01 challenge.
#[test]
fn a_dns01_authorization_without_the_challenge_or_turned_invalid_ends_the_order() {
    let (account_key, certificate_key) = keys();
    let plan = dns01_plan(&["example.net", "*.example.net"]);
    let mut order = Order::new(plan.clone(), &account_key, &certificate_key);
    at_two_authorizations(&mut order);
    let mut http_alone = dns01_authorization("pending", false, 1);
    http_alone["challenges"] = serde_json::json!([
        { "type": "http-01", "url": "https://ca.test/chall/h1", "token": "h" },
    ]);
    let Step::Failed(problem) = order.step(&answer(200, http_alone)) else {
        panic!("no DNS-01 challenge to answer");
    };
    assert!(
        problem.detail().contains("offers no dns-01"),
        "{}",
        problem.detail()
    );

    let mut order = Order::new(plan, &account_key, &certificate_key);
    published(&mut order);
    sent(order.step(&answer(200, serde_json::json!({ "status": "pending" }))));
    order.step(&answer(200, serde_json::json!({ "status": "pending" })));
    let mut invalid = dns01_authorization("invalid", false, 1);
    invalid["challenges"][1]["error"] =
        serde_json::json!({ "type": "urn:ietf:params:acme:error:dns", "detail": "SERVFAIL" });
    let Step::Failed(problem) = order.step(&answer(200, invalid)) else {
        panic!("the authorization turned invalid");
    };
    assert_eq!(
        (problem.kind().unwrap_or_default(), problem.detail()),
        ("urn:ietf:params:acme:error:dns", "SERVFAIL")
    );
}

/// An identifier never holds a wildcard, which comes from the `wildcard` field alone. A base in
/// capitals still matches the wildcard of the plan.
#[test]
fn an_identifier_with_a_star_is_refused() {
    let (account_key, certificate_key) = keys();
    for wildcard in [false, true] {
        let mut order = Order::new(
            dns01_plan(&["example.net", "*.example.net"]),
            &account_key,
            &certificate_key,
        );
        at_two_authorizations(&mut order);
        let mut starred = dns01_authorization("pending", wildcard, 1);
        starred["identifier"]["value"] = serde_json::json!("*.example.net");
        let Step::Failed(problem) = order.step(&answer(200, starred)) else {
            panic!("an identifier with a star is refused, wildcard {wildcard}");
        };
        assert!(
            problem
                .detail()
                .contains("names a wildcard, and an identifier holds none"),
            "{}",
            problem.detail()
        );
        assert!(
            !problem.detail().contains("example.net"),
            "{}",
            problem.detail()
        );
    }
    let mut order = Order::new(
        dns01_plan(&["*.example.net"]),
        &account_key,
        &certificate_key,
    );
    sent(at_order(&mut order, order_for(&["*.example.net"])));
    let mut capitals = dns01_authorization("pending", true, 1);
    capitals["identifier"]["value"] = serde_json::json!("EXAMPLE.net");
    let Step::Publish { challenges, .. } = order.step(&answer(200, capitals)) else {
        panic!("the base in capitals matches the wildcard of the plan");
    };
    assert_eq!(challenges[0].name, "*.example.net");
}

/// The value of section 8.4 for the key authorization of the fixed key of `jws`. The digest
/// came from `openssl dgst -sha256 -binary` and `openssl base64`, with `+/` turned into `-_`
/// and the padding cut, and from the `hashlib` and `base64` modules of Python.
#[test]
fn the_dns01_value_is_the_digest_of_the_key_authorization() {
    let key_authorization = "token-1.QjDP0FWh952EF40bmXYMXM556ZDJiKxwrdiuItSbFDE";
    assert_eq!(
        dns01_record("dns.example.net", key_authorization),
        Dns01Record {
            owner: "_acme-challenge.dns.example.net".to_owned(),
            value: "JeUeUdF39EZk2D5NExf0aKLwhnjoNk6Pl4QuOeofDQk".to_owned(),
        }
    );
    assert_eq!(ChallengeKind::Dns01.wire(), "dns-01");
}

/// A wildcard shares the record name of its base name, and the name is read in lower case and
/// without a final dot. Only the leading `*.` goes.
#[test]
fn the_record_name_of_a_wildcard_is_the_name_below_it() {
    for name in [
        "*.example.net",
        "example.net",
        "*.Example.NET.",
        "EXAMPLE.net.",
    ] {
        assert_eq!(
            dns01_record(name, "k").owner,
            "_acme-challenge.example.net",
            "{name}"
        );
    }
    assert_eq!(
        dns01_record("www.*.example.net", "k").owner,
        "_acme-challenge.www.*.example.net"
    );
}
