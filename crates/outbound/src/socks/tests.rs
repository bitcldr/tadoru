#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

const OFFERS: [Method; 2] = [Method::NoAuthentication, Method::UsernamePassword];

fn connect_of(input: &[u8]) -> Result<Read, SocksProblem> {
    read(input, Reply::Connect)
}

fn complete(length: usize) -> Result<Read, SocksProblem> {
    Ok(Read::Complete { length })
}

fn incomplete(more: usize) -> Result<Read, SocksProblem> {
    Ok(Read::Incomplete { more })
}

/// A reply of `CONNECT` that succeeded, bound to 192.0.2.7:1080.
const BOUND_V4: [u8; 10] = [0x05, 0x00, 0x00, 0x01, 192, 0, 2, 7, 0x04, 0x38];

#[test]
fn each_reply_code_from_1_to_8_refuses_with_its_name_of_rfc_1928() {
    let names = [
        (1, "general SOCKS server failure"),
        (2, "connection not allowed by ruleset"),
        (3, "network unreachable"),
        (4, "host unreachable"),
        (5, "connection refused"),
        (6, "TTL expired"),
        (7, "command not supported"),
        (8, "address type not supported"),
    ];
    for (code, name) in names {
        let mut reply = BOUND_V4;
        reply[1] = code;
        let problem = connect_of(&reply).unwrap_err();
        let SocksProblem::Refused(refused) = &problem else {
            panic!("code {code}: {problem:?}");
        };
        assert_eq!(refused.value(), code);
        assert_eq!(
            problem.to_string(),
            format!("the proxy refused the connection: {name}")
        );
    }
}

#[test]
fn reply_codes_from_9_to_255_refuse_by_their_number() {
    for code in 9..=255u8 {
        let mut reply = BOUND_V4;
        reply[1] = code;
        match connect_of(&reply) {
            Err(SocksProblem::Refused(refused)) => assert_eq!(refused.value(), code),
            other => panic!("code {code}: {other:?}"),
        }
    }
    for (code, text) in [
        (0x09, "reply code 0x09"),
        (0xF0, "reply code 0xF0"),
        (0xF6, "reply code 0xF6"),
        (0xFF, "reply code 0xFF"),
    ] {
        assert_eq!(ReplyCode::new(code).unwrap().to_string(), text);
    }
    assert_eq!(ReplyCode::new(0), None);
    assert_eq!(connect_of(&BOUND_V4), complete(10));
}

#[test]
fn a_reply_code_refuses_after_two_bytes() {
    assert_eq!(
        connect_of(&[0x05, 0x05]),
        Err(SocksProblem::Refused(ReplyCode::new(5).unwrap()))
    );
    assert_eq!(connect_of(&[0x05, 0x00]), incomplete(2));
}

#[test]
fn each_address_type_gives_the_length_of_its_reply() {
    let mut six = vec![0x05, 0x00, 0x00, 0x04];
    six.extend([0x20, 0x01, 0x0d, 0xb8]);
    six.extend([0; 11]);
    six.extend([0x01, 0x01, 0xBB]);
    assert_eq!(six.len(), 22);
    assert_eq!(connect_of(&six), complete(22));
    assert_eq!(connect_of(&six[..21]), incomplete(1));

    let short = [0x05, 0x00, 0x00, 0x03, 0x01, b'a', 0x00, 0x35];
    assert_eq!(connect_of(&short), complete(8));

    let mut long = vec![0x05, 0x00, 0x00, 0x03, 0xFF];
    long.extend([b'q'; 255]);
    long.extend([0x00, 0x35]);
    assert_eq!(long.len(), 262);
    assert_eq!(LONGEST, long.len());
    assert_eq!(connect_of(&long), complete(262));
    assert_eq!(connect_of(&long[..261]), incomplete(1));
}

#[test]
fn only_address_types_1_3_and_4_pass_the_head() {
    for atyp in 0..=255u8 {
        let result = connect_of(&[0x05, 0x00, 0x00, atyp]);
        match atyp {
            1 => assert_eq!(result, incomplete(6)),
            3 => assert_eq!(result, incomplete(1)),
            4 => assert_eq!(result, incomplete(18)),
            _ => assert_eq!(result, Err(SocksProblem::AddressType { found: atyp })),
        }
    }
}

#[test]
fn a_bound_domain_of_length_0_is_refused() {
    assert_eq!(
        connect_of(&[0x05, 0x00, 0x00, 0x03, 0x00, 0x00, 0x35]),
        Err(SocksProblem::EmptyDomain)
    );
    assert_eq!(
        connect_of(&[0x05, 0x00, 0x00, 0x03, 0x00]),
        Err(SocksProblem::EmptyDomain)
    );
}

#[test]
fn a_reserved_byte_that_is_not_0_is_refused() {
    for found in 1..=255u8 {
        let mut reply = BOUND_V4;
        reply[2] = found;
        assert_eq!(connect_of(&reply), Err(SocksProblem::Reserved { found }));
    }
}

#[test]
fn a_version_that_is_not_5_or_1_is_refused() {
    for found in 0..=255u8 {
        let mut reply = BOUND_V4;
        reply[0] = found;
        let expected = match found {
            5 => complete(10),
            _ => Err(SocksProblem::Version { expected: 5, found }),
        };
        assert_eq!(connect_of(&reply), expected, "connect, version {found}");
        for offer in OFFERS {
            let expected = match found {
                5 => complete(2),
                _ => Err(SocksProblem::Version { expected: 5, found }),
            };
            let reply = [found, offer.to_wire()];
            assert_eq!(read(&reply, Reply::Method(offer)), expected, "method");
        }
        let expected = match found {
            1 => complete(2),
            _ => Err(SocksProblem::Version { expected: 1, found }),
        };
        assert_eq!(read(&[found, 0x00], Reply::Login), expected, "login");
    }
    assert_eq!(
        SocksProblem::Version {
            expected: 5,
            found: 0x48
        }
        .to_string(),
        "the proxy answered version 0x48, where version 5 is due. Check that it is a SOCKS5 proxy"
    );
}

#[test]
fn the_proxy_must_choose_the_method_that_was_offered() {
    let none = Reply::Method(Method::NoAuthentication);
    let login = Reply::Method(Method::UsernamePassword);
    assert_eq!(read(&[0x05, 0x00], none), complete(2));
    assert_eq!(read(&[0x05, 0x02], login), complete(2));
    assert_eq!(
        read(&[0x05, 0x02], none),
        Err(SocksProblem::MethodNotOffered { method: 0x02 })
    );
    assert_eq!(
        read(&[0x05, 0x00], login),
        Err(SocksProblem::MethodNotOffered { method: 0x00 })
    );
    assert_eq!(
        read(&[0x05, 0x01], login),
        Err(SocksProblem::MethodNotOffered { method: 0x01 })
    );
    let refused = read(&[0x05, 0xFF], none).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the proxy does not accept a connection without authentication"
    );
    let refused = read(&[0x05, 0xFF], login).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "the proxy refused user and password authentication"
    );
}

#[test]
fn a_login_status_that_is_not_0_is_refused() {
    for status in 1..=255u8 {
        assert_eq!(
            read(&[0x01, status], Reply::Login),
            Err(SocksProblem::LoginRefused { status })
        );
    }
}

#[test]
fn a_reply_cut_short_asks_for_the_bytes_it_needs() {
    let asks: [(&[u8], usize); 8] = [
        (&[], 2),
        (&[0x05], 1),
        (&[0x05, 0x00], 2),
        (&[0x05, 0x00, 0x00], 1),
        (&[0x05, 0x00, 0x00, 0x01], 6),
        (&[0x05, 0x00, 0x00, 0x04], 18),
        (&[0x05, 0x00, 0x00, 0x03], 1),
        (&[0x05, 0x00, 0x00, 0x03, 0x0A], 12),
    ];
    for (input, more) in asks {
        assert_eq!(connect_of(input), incomplete(more), "{input:02x?}");
    }
    for offer in OFFERS {
        assert_eq!(read(&[], Reply::Method(offer)), incomplete(2));
        assert_eq!(read(&[0x05], Reply::Method(offer)), incomplete(1));
    }
    assert_eq!(read(&[], Reply::Login), incomplete(2));
    assert_eq!(read(&[0x01], Reply::Login), incomplete(1));
}

#[test]
fn a_frame_followed_by_tunnel_bytes_takes_its_own_length() {
    let mut input = BOUND_V4.to_vec();
    input.extend(b"\x16\x03\x01 the first bytes of TLS");
    assert_eq!(connect_of(&input), complete(10));
    assert_eq!(
        read(
            &[0x05, 0x02, 0x01, 0x00],
            Reply::Method(Method::UsernamePassword)
        ),
        complete(2)
    );
}

fn secret(text: &str) -> Secret {
    Secret::new(text)
}

#[test]
fn the_offer_names_one_method() {
    let to = Address::Ip("192.0.2.1:853".parse().unwrap());
    let plain = Request::new(to, None).unwrap();
    assert_eq!(plain.offer(), [0x05, 0x01, 0x00]);
    assert_eq!(plain.method(), Method::NoAuthentication);
    assert_eq!(plain.expose_login(), None);
    let password = secret("pw");
    let login = Login {
        user: "tor",
        password: &password,
    };
    let with = Request::new(to, Some(login)).unwrap();
    assert_eq!(with.offer(), [0x05, 0x01, 0x02]);
    assert_eq!(with.method(), Method::UsernamePassword);
    assert_eq!(
        with.expose_login(),
        Some(&[0x01, 0x03, b't', b'o', b'r', 0x02, b'p', b'w'][..])
    );
}

#[test]
fn connect_writes_each_kind_of_address() {
    let cases: [(Address<'_>, &[u8]); 4] = [
        (
            Address::Ip("192.0.2.1:853".parse().unwrap()),
            &[0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x03, 0x55],
        ),
        (
            Address::Ip("[::ffff:192.0.2.1]:853".parse().unwrap()),
            &[0x05, 0x01, 0x00, 0x01, 192, 0, 2, 1, 0x03, 0x55],
        ),
        (
            Address::Ip("[2001:db8::1]:443".parse().unwrap()),
            &[
                0x05, 0x01, 0x00, 0x04, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0x01, 0x01, 0xBB,
            ],
        ),
        (
            Address::Domain {
                host: "dns.example",
                port: 853,
            },
            &[
                0x05, 0x01, 0x00, 0x03, 0x0B, b'd', b'n', b's', b'.', b'e', b'x', b'a', b'm', b'p',
                b'l', b'e', 0x03, 0x55,
            ],
        ),
    ];
    for (address, bytes) in cases {
        assert_eq!(Request::new(address, None).unwrap().connect(), bytes);
    }
}

#[test]
fn a_destination_converts_to_its_address() {
    let address = Destination::Address("192.0.2.1:853".parse().unwrap());
    assert_eq!(
        Address::from(&address),
        Address::Ip("192.0.2.1:853".parse().unwrap())
    );
    let target = tadoru_core::Target::host(tadoru_core::PeerName::parse("dns.lan").unwrap(), 853);
    let name = &target.destinations()[0];
    assert_eq!(
        Address::from(name),
        Address::Domain {
            host: "dns.lan",
            port: 853
        }
    );
}

#[test]
fn a_domain_a_user_and_a_password_of_255_bytes_are_taken_and_of_256_refused() {
    let at_most = "a".repeat(255);
    let past = "a".repeat(256);
    let password = secret("pw");
    let request = Request::new(
        Address::Domain {
            host: &at_most,
            port: 80,
        },
        None,
    )
    .unwrap();
    assert_eq!(request.connect()[3..5], [0x03, 0xFF]);
    assert_eq!(request.connect().len(), 4 + 1 + 255 + 2);
    assert_eq!(
        Request::new(
            Address::Domain {
                host: &past,
                port: 80
            },
            None
        )
        .unwrap_err(),
        SocksProblem::NameTooLong
    );

    let to = Address::Ip("192.0.2.1:9050".parse().unwrap());
    let user = Request::new(
        to,
        Some(Login {
            user: &at_most,
            password: &password,
        }),
    )
    .unwrap();
    assert_eq!(user.expose_login().unwrap()[..2], [0x01, 0xFF]);
    assert_eq!(
        Request::new(
            to,
            Some(Login {
                user: &past,
                password: &password
            })
        )
        .unwrap_err(),
        SocksProblem::UserTooLong
    );

    let long = secret(&at_most);
    let taken = Request::new(
        to,
        Some(Login {
            user: "u",
            password: &long,
        }),
    )
    .unwrap();
    assert_eq!(taken.expose_login().unwrap()[..4], [0x01, 0x01, b'u', 0xFF]);
    assert_eq!(taken.expose_login().unwrap().len(), 4 + 255);
    let longer = secret(&past);
    assert_eq!(
        Request::new(
            to,
            Some(Login {
                user: "u",
                password: &longer
            })
        )
        .unwrap_err(),
        SocksProblem::PasswordTooLong
    );
}

#[test]
fn the_bound_counts_bytes_of_utf8_and_never_cuts_a_character() {
    let password = secret("pw");
    let to = Address::Ip("192.0.2.1:9050".parse().unwrap());
    let three = "\u{20AC}".repeat(85);
    assert_eq!(three.len(), 255);
    let taken = Request::new(
        to,
        Some(Login {
            user: &three,
            password: &password,
        }),
    )
    .unwrap();
    assert_eq!(&taken.expose_login().unwrap()[2..257], three.as_bytes());
    let past = format!("{three}a");
    assert_eq!(
        Request::new(
            to,
            Some(Login {
                user: &past,
                password: &password
            })
        )
        .unwrap_err(),
        SocksProblem::UserTooLong
    );
}

#[test]
fn empty_values_are_refused() {
    let to = Address::Ip("192.0.2.1:9050".parse().unwrap());
    let password = secret("pw");
    let empty = secret("");
    assert_eq!(
        Request::new(Address::Domain { host: "", port: 80 }, None).unwrap_err(),
        SocksProblem::NameEmpty
    );
    assert_eq!(
        Request::new(
            to,
            Some(Login {
                user: "",
                password: &password
            })
        )
        .unwrap_err(),
        SocksProblem::UserEmpty
    );
    assert_eq!(
        Request::new(
            to,
            Some(Login {
                user: "u",
                password: &empty
            })
        )
        .unwrap_err(),
        SocksProblem::PasswordEmpty
    );
}

#[test]
fn no_output_holds_the_user_or_the_password() {
    const USER: &str = "user-marker-7d1";
    const PASSWORD: &str = "password-marker-93f";
    let password = secret(PASSWORD);
    let login = Login {
        user: USER,
        password: &password,
    };
    let to = Address::Ip("192.0.2.1:9050".parse().unwrap());
    let request = Request::new(to, Some(login)).unwrap();
    let bytes = request.expose_login().unwrap();
    let held = String::from_utf8_lossy(bytes);
    // The control: the markers are in the bytes that go to the proxy.
    assert!(held.contains(USER) && held.contains(PASSWORD), "{held}");

    let mut outputs = vec![format!("{login:?}"), format!("{request:?}")];
    let long_user = format!("{USER}{}", "u".repeat(255));
    let long_password = secret(&format!("{PASSWORD}{}", "p".repeat(255)));
    let refusals = [
        Request::new(
            to,
            Some(Login {
                user: &long_user,
                password: &password,
            }),
        ),
        Request::new(
            to,
            Some(Login {
                user: USER,
                password: &long_password,
            }),
        ),
    ];
    for refusal in refusals {
        let problem = refusal.unwrap_err();
        outputs.push(format!("{problem}"));
        outputs.push(format!("{problem:?}"));
    }
    for output in &outputs {
        assert!(!output.contains(USER), "{output}");
        assert!(!output.contains(PASSWORD), "{output}");
    }
    assert_eq!(
        outputs[0],
        "Login { user: <redacted>, password: <redacted> }"
    );
    assert!(
        outputs[1].contains("login: Some(\"set\")"),
        "{}",
        outputs[1]
    );
}
