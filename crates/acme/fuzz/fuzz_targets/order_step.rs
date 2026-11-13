//! Fuzz the order machine: any answers in, a step out each time, and never a panic.
//!
//! Every answer comes from an ACME authority, which is a host somebody else runs. The machine
//! reads its status, its headers and its JSON, so this target hands it answers that nobody here
//! wrote, one after the other.
//!
//! The input is a list of answers. Each is one octet that picks the status, one octet of flags
//! (bit 0 a nonce, bit 1 a location, bit 2 a `Retry-After` of the next octet in seconds), two
//! octets of body length, and the body. The first octet of the input picks the challenge: 2 is
//! DNS-01, 4 is DNS-01 with the wildcard of the first name in the plan, any other even octet
//! HTTP-01, and an odd one TLS-ALPN-01. Before DNS-01 the low bit alone decided, so only an input
//! that starts with 2 or 4 changed its challenge.
//!
//! What this target holds the machine to:
//!
//! - It never panics.
//! - A wait is never longer than a minute.
//! - A challenge it asks to serve has a base64url token and a name of the order.
//! - DNS-01 never asks to serve one challenge alone. It publishes every challenge at once.
//! - Each published challenge has a base64url token and a name of the order. Its record stands at
//!   `_acme-challenge.` and the name without `*.`, and its value is 43 base64url characters. The
//!   value of a known key authorization is held by the unit test of `dns01_record`.
//! - After `Issued` or `Failed`, every step is `Failed`.
//!
//! `docs/08-encrypted-transports/06-acme.md` has the machine.

#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use acme::der::CertificateKey;
use acme::jws::AccountKey;
use acme::order::{Answer, ChallengeKind, Order, Plan, Step, dns01_record};
use libfuzzer_sys::fuzz_target;

const STATUSES: [u16; 8] = [200, 201, 204, 400, 403, 404, 429, 500];

fn keys() -> &'static (AccountKey, CertificateKey) {
    static KEYS: OnceLock<(AccountKey, CertificateKey)> = OnceLock::new();
    KEYS.get_or_init(|| {
        (
            AccountKey::generate().expect("a key").0,
            CertificateKey::generate().expect("a key").0,
        )
    })
}

/// The next answer of `input`, or `None` where the input ends.
fn next(input: &mut &[u8]) -> Option<Answer> {
    let (&[status, flags, high, low], rest) = input.split_first_chunk::<4>()?;
    let len = usize::from(u16::from_be_bytes([high, low])).min(rest.len());
    let (body, mut rest) = rest.split_at(len);
    let mut answer = Answer {
        status: STATUSES[usize::from(status) % STATUSES.len()],
        body: body.to_vec(),
        ..Answer::default()
    };
    if flags & 1 != 0 {
        answer.nonce = Some(format!("nonce-{}", rest.len()));
    }
    if flags & 2 != 0 {
        answer.location = Some(format!("https://ca.test/at/{}", rest.len()));
    }
    if flags & 4 != 0
        && let Some((seconds, after)) = rest.split_first()
    {
        answer.retry_after = Some(Duration::from_secs(u64::from(*seconds) * 4));
        rest = after;
    }
    *input = rest;
    Some(answer)
}

fuzz_target!(|data: &[u8]| {
    let Some((choice, mut input)) = data.split_first() else {
        return;
    };
    let mut names = vec!["dns.example.net".to_owned(), "doh.example.net".to_owned()];
    if *choice == 4 {
        names.push("*.dns.example.net".to_owned());
    }
    let plan = Plan {
        directory: "https://ca.test/dir".to_owned(),
        names,
        contact: Vec::new(),
        challenge: match choice {
            2 | 4 => ChallengeKind::Dns01,
            even if even & 1 == 0 => ChallengeKind::Http01,
            _ => ChallengeKind::TlsAlpn01,
        },
        replaces: None,
        dns01_skip: Vec::new(),
    };
    let base64url = |text: &str| {
        !text.is_empty()
            && text
                .bytes()
                .all(|octet| octet.is_ascii_alphanumeric() || b"-_".contains(&octet))
    };
    let (account_key, certificate_key) = keys();
    let mut order = Order::new(plan.clone(), account_key, certificate_key);
    let mut ended = false;
    order.start();
    while let Some(answer) = next(&mut input) {
        let step = order.step(&answer);
        if ended {
            assert!(
                matches!(step, Step::Failed(_)),
                "a step after the end: {step:?}"
            );
            continue;
        }
        match step {
            Step::Wait { until, .. } => assert!(until <= Duration::from_secs(60), "{until:?}"),
            Step::Respond { challenge, .. } => {
                assert_ne!(plan.challenge, ChallengeKind::Dns01, "DNS-01 publishes");
                assert!(plan.names.contains(&challenge.name), "{}", challenge.name);
                assert!(base64url(&challenge.token), "{}", challenge.token);
            }
            Step::Publish { challenges, .. } => {
                assert_eq!(
                    plan.challenge,
                    ChallengeKind::Dns01,
                    "only DNS-01 publishes"
                );
                assert!(!challenges.is_empty(), "a publish holds a challenge");
                for challenge in &challenges {
                    assert!(plan.names.contains(&challenge.name), "{}", challenge.name);
                    assert!(base64url(&challenge.token), "{}", challenge.token);
                    let base = challenge.name.strip_prefix("*.").unwrap_or(&challenge.name);
                    let record = dns01_record(&challenge.name, &challenge.key_authorization);
                    assert_eq!(record.owner, format!("_acme-challenge.{base}"));
                    assert!(
                        record.value.len() == 43 && base64url(&record.value),
                        "{}",
                        record.value
                    );
                }
            }
            Step::Issued(_) | Step::Failed(_) => ended = true,
            Step::Send(_) => {}
        }
    }
});
