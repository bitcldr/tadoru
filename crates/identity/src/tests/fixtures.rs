//! A provider of the tests, which signs with the keys that the RFCs print.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::rsa::KeyPairComponents;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
    RsaPublicKeyComponents,
};
use serde_json::{Value, json};
use tadoru_core::Secret;

use crate::fuzzing::vectors::{EC_X, EC_Y, ED_X, RSA_E, RSA_N, private};
pub(super) use crate::fuzzing::{
    CLIENT, ISSUER, METADATA, NONCE, NOW, expected, expected_confirmation,
};
use crate::{
    ClientAuth, Confirmation, FlowProblem, Grant, HttpsUrl, IdToken, Issuer, KeySet, LoginStart,
    Mark, Metadata, Provider, Purpose, RedirectUri, Registration, RegistrationParts, TokenProblem,
    Verifier,
};

pub(super) fn encode(octets: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(octets)
}

pub(super) fn decode(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap()
}

/// Who signs a token.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Signer {
    Rsa,
    Ec,
    Ed,
    /// An Ed25519 key of nobody that the provider knows.
    Stranger,
}

impl Signer {
    pub(super) const OF_THE_PROVIDER: [Self; 3] = [Self::Rsa, Self::Ec, Self::Ed];

    pub(super) fn algorithm(self) -> &'static str {
        match self {
            Self::Rsa => "RS256",
            Self::Ec => "ES256",
            Self::Ed | Self::Stranger => "EdDSA",
        }
    }

    pub(super) fn kid(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::Ec => "ec",
            Self::Ed => "ed",
            Self::Stranger => "stranger",
        }
    }

    /// The public key, with its name.
    pub(super) fn jwk(self) -> Value {
        match self {
            Self::Rsa => json!({"kid": "rsa", "kty": "RSA", "n": RSA_N, "e": RSA_E}),
            Self::Ec => json!({"kid": "ec", "kty": "EC", "crv": "P-256", "x": EC_X, "y": EC_Y}),
            Self::Ed => json!({"kid": "ed", "kty": "OKP", "crv": "Ed25519", "x": ED_X}),
            Self::Stranger => {
                use ring::signature::KeyPair as _;
                let x = encode(stranger().public_key());
                json!({"kid": "stranger", "kty": "OKP", "crv": "Ed25519", "x": x})
            }
        }
    }

    pub(super) fn sign(self, data: &[u8]) -> Vec<u8> {
        let random = SystemRandom::new();
        match self {
            Self::Rsa => {
                let pair = RsaKeyPair::from_components(&KeyPairComponents {
                    public_key: RsaPublicKeyComponents {
                        n: decode(RSA_N),
                        e: decode(RSA_E),
                    },
                    d: decode(private::RSA_D),
                    p: decode(private::RSA_P),
                    q: decode(private::RSA_Q),
                    dP: decode(private::RSA_DP),
                    dQ: decode(private::RSA_DQ),
                    qInv: decode(private::RSA_QI),
                })
                .unwrap();
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &random, data, &mut signature)
                    .unwrap();
                signature
            }
            Self::Ec => {
                let point = [vec![4], decode(EC_X), decode(EC_Y)].concat();
                let pair = EcdsaKeyPair::from_private_key_and_public_key(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    &decode(private::EC_D),
                    &point,
                    &random,
                )
                .unwrap();
                pair.sign(&random, data).unwrap().as_ref().to_vec()
            }
            Self::Ed => {
                Ed25519KeyPair::from_seed_and_public_key(&decode(private::ED_D), &decode(ED_X))
                    .unwrap()
                    .sign(data)
                    .as_ref()
                    .to_vec()
            }
            Self::Stranger => stranger().sign(data).as_ref().to_vec(),
        }
    }

    /// The header of a good token.
    pub(super) fn header(self) -> Value {
        json!({"alg": self.algorithm(), "kid": self.kid(), "typ": "JWT"})
    }

    /// A token of these two texts, with a signature that holds.
    pub(super) fn token(self, header: &str, payload: &str) -> String {
        self.token_of_parts(&encode(header), &encode(payload))
    }

    /// The same from the two parts as they stand in the token, whatever they are.
    pub(super) fn token_of_parts(self, header: &str, payload: &str) -> String {
        let input = format!("{header}.{payload}");
        let signature = encode(self.sign(input.as_bytes()));
        format!("{input}.{signature}")
    }
}

fn stranger() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap()
}

/// `base` with the members of `changes`. A `null` in `changes` stays a `null`.
pub(super) fn with(mut base: Value, changes: Value) -> Value {
    for (name, value) in changes.as_object().unwrap() {
        base[name] = value.clone();
    }
    base
}

/// `base` with no member `name`, which has to be there.
pub(super) fn without(mut base: Value, name: &str) -> Value {
    base.as_object_mut().unwrap().remove(name).unwrap();
    base
}

/// The claims of a good token, for a login and for a confirmation that began at [`NOW`].
pub(super) fn claims() -> Value {
    json!({
        "iss": ISSUER, "sub": "248289761001", "aud": CLIENT, "nonce": NONCE,
        "exp": NOW + 300, "iat": NOW, "auth_time": NOW,
    })
}

pub(super) fn issuer() -> Issuer {
    Issuer::parse(ISSUER).unwrap()
}

pub(super) fn metadata() -> Metadata {
    Metadata::read(METADATA.as_bytes(), &issuer()).unwrap()
}

/// A set of these keys.
pub(super) fn key_set(keys: Vec<Value>) -> KeySet {
    KeySet::read(&metadata(), json!({"keys": keys}).to_string().as_bytes()).unwrap()
}

/// The three keys of the provider.
pub(super) fn keys() -> KeySet {
    key_set(Signer::OF_THE_PROVIDER.map(Signer::jwk).to_vec())
}

/// The login of `token`, with these keys.
pub(super) fn login_with(token: &str, keys: &KeySet) -> Result<IdToken, TokenProblem> {
    crate::check_id_token(token, keys, &expected(&issuer()))
}

/// The login of a token with these claims, signed by the provider.
pub(super) fn login(claims: &Value) -> Result<IdToken, TokenProblem> {
    let token = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims.to_string());
    login_with(&token, &keys())
}

/// The confirmation of the same token, for a flow that began at `started_at`.
pub(super) fn confirmed(claims: &Value, started_at: i64) -> Result<Confirmation, TokenProblem> {
    let token = Signer::Ed.token(&Signer::Ed.header().to_string(), &claims.to_string());
    crate::check_confirmation(
        &token,
        &keys(),
        expected_confirmation(&issuer(), started_at),
    )
}

/// The secret of the client, with each character that an encoding can lose.
pub(super) const CLIENT_SECRET: &str = "a%b+c:d é";

/// The mark of the settings of every test.
pub(super) const SETTINGS: Mark = Mark::new([1; 16]);

pub(super) fn registration_parts() -> RegistrationParts {
    RegistrationParts {
        mark: SETTINGS,
        issuer: issuer(),
        metadata_url: None,
        redirect_uri: RedirectUri::of(&HttpsUrl::parse("https://dns1.lan:5343").unwrap()).unwrap(),
        client_id: CLIENT.to_owned(),
        client_secret: Secret::new(CLIENT_SECRET),
        client_auth: ClientAuth::Basic,
        scopes: vec!["openid".to_owned(), "profile".to_owned()],
        groups_claim: "groups".to_owned(),
    }
}

/// A provider with these settings, whose metadata have the members of `changes`.
pub(super) fn provider(
    parts: RegistrationParts,
    changes: Value,
) -> Result<Arc<Provider>, FlowProblem> {
    let document = with(serde_json::from_str(METADATA).unwrap(), changes).to_string();
    let metadata = Metadata::read(document.as_bytes(), &issuer()).unwrap();
    Provider::new(Arc::new(Registration::new(parts)?), metadata).map(Arc::new)
}

/// The start of a login at `provider`, with the verifier that RFC 7636 appendix B prints.
pub(super) fn start(provider: &Provider, purpose: Purpose) -> LoginStart {
    let octets = decode("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    provider.start(
        Secret::new("state-1"),
        Secret::new(NONCE),
        Verifier::new(octets.try_into().unwrap()),
        purpose,
    )
}

/// The grant of the code `code-1`, which a good callback brought.
pub(super) fn grant(provider: &Arc<Provider>, purpose: Purpose) -> Grant {
    let start = start(provider, purpose);
    let answer = "code=code-1&state=state-1";
    provider.check_callback(start, answer).unwrap()
}
