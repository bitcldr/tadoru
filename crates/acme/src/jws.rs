//! The signed body of an ACME request: a JWS in the flattened JSON serialization (RFC 7515
//! section 7.2.2), signed with ES256 by the account key (RFC 8555 section 6.2).
//!
//! The account key is an ECDSA key on the P-256 curve. Its JWK names the curve and the two
//! coordinates of the public point (RFC 7518 section 6.2.1). Its thumbprint is the SHA-256 of that
//! JWK in the canonical form of RFC 7638, and the key authorization of a challenge ends with it
//! (RFC 8555 section 8.1).

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::json;

/// Why an account key could not be made, read or used.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JwsError {
    /// The PKCS #8 document is not a P-256 key that ring reads.
    #[error("the account key is not a P-256 key in PKCS #8")]
    KeyRejected,
    /// ring could not make a key or a signature, which needs the random source of the system.
    #[error("the system random source failed")]
    Unspecified,
}

/// Who signs a request: the key itself, for the request that creates the account, or the account
/// URL, for every other request (RFC 8555 section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signer<'a> {
    /// The protected header carries `jwk`.
    Jwk,
    /// The protected header carries `kid`, the account URL.
    Kid(&'a str),
}

/// The account key: ECDSA on P-256, which JWS calls ES256.
#[derive(Debug)]
pub struct AccountKey {
    pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl AccountKey {
    /// A new key, and its PKCS #8 document, which is what the store writes.
    pub fn generate() -> Result<(Self, Vec<u8>), JwsError> {
        let rng = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| JwsError::Unspecified)?;
        let pkcs8 = document.as_ref().to_vec();
        Ok((Self::from_pkcs8(&pkcs8)?, pkcs8))
    }

    /// The key of a PKCS #8 document.
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self, JwsError> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
            .map_err(|_| JwsError::KeyRejected)?;
        Ok(Self { pair, rng })
    }

    /// The public JWK in the canonical form of RFC 7638 section 3: the required members in
    /// lexicographic order, with no white space. The thumbprint hashes these exact octets.
    pub fn jwk(&self) -> String {
        // ring gives the public point uncompressed: 0x04, then X, then Y, 32 octets each.
        let point = self.pair.public_key().as_ref();
        let (x, y) = point[1..].split_at(32);
        format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            base64url(x),
            base64url(y)
        )
    }

    /// The JWK thumbprint: base64url of the SHA-256 of the canonical JWK (RFC 7638 section 3).
    pub fn thumbprint(&self) -> String {
        base64url(ring::digest::digest(&ring::digest::SHA256, self.jwk().as_bytes()).as_ref())
    }

    /// The key authorization of a challenge `token`: the token, a period, and the thumbprint of
    /// this key (RFC 8555 section 8.1).
    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }

    /// The body of a POST to `url`: a flattened JWS of `payload`, signed by this key, with `nonce`
    /// in its protected header. An empty `payload` is a POST-as-GET (RFC 8555 section 6.3).
    pub fn sign(
        &self,
        url: &str,
        nonce: &str,
        signer: Signer<'_>,
        payload: &[u8],
    ) -> Result<String, JwsError> {
        let mut protected = json!({ "alg": "ES256", "nonce": nonce, "url": url });
        match signer {
            Signer::Jwk => protected["jwk"] = self.jwk_value()?,
            Signer::Kid(account) => protected["kid"] = json!(account),
        }
        self.flattened(&protected, payload)
    }

    /// The inner JWS of a key change, signed by the new key: `jwk` and `url` in the protected
    /// header and no nonce (RFC 8555 section 7.3.5). The outer request carries it as its payload.
    pub fn sign_key_change(&self, url: &str, payload: &[u8]) -> Result<String, JwsError> {
        let protected = json!({ "alg": "ES256", "jwk": self.jwk_value()?, "url": url });
        self.flattened(&protected, payload)
    }

    /// The public JWK as a JSON value, for a protected header or the `oldKey` of a key change.
    pub fn jwk_value(&self) -> Result<serde_json::Value, JwsError> {
        // The canonical JWK is JSON that `jwk` wrote, so it always reads back.
        serde_json::from_str(&self.jwk()).map_err(|_| JwsError::Unspecified)
    }

    /// The flattened JWS of `payload` under `protected`, signed by this key.
    fn flattened(&self, protected: &serde_json::Value, payload: &[u8]) -> Result<String, JwsError> {
        let protected = base64url(protected.to_string().as_bytes());
        let payload = base64url(payload);
        let signing_input = format!("{protected}.{payload}");
        // The fixed form: R and S, 32 octets each, which is what ES256 asks for (RFC 7518
        // section 3.4).
        let signature = self
            .pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|_| JwsError::Unspecified)?;
        Ok(json!({
            "protected": protected,
            "payload": payload,
            "signature": base64url(signature.as_ref()),
        })
        .to_string())
    }

    /// The key from its two halves, for a test that needs a fixed key.
    #[cfg(test)]
    pub(crate) fn from_parts(private: &[u8], public: &[u8]) -> Result<Self, JwsError> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            private,
            public,
            &rng,
        )
        .map_err(|_| JwsError::KeyRejected)?;
        Ok(Self { pair, rng })
    }
}

/// Base64url without padding (RFC 4648 section 5, RFC 7515 section 2).
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let bits = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for index in 0..=chunk.len() {
            out.push(char::from(
                ALPHABET[((bits >> (18 - 6 * index)) & 63) as usize],
            ));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    /// A P-256 key that `openssl genpkey` made for this test, as its scalar and its public point.
    const PRIVATE: &str = "7958aaff838fbde23e4df9ffc8abfc84e221948f8ce79583ac20785f7cde7477";
    const PUBLIC: &str = "045d561c42d26f8ee955d3533c11cc312f374693598b7eff33ed6b184d08c1b4\
                          66683cf66484496a481257c60a3be88d5616607a4a48906f97579b8296bc53099d";

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    fn fixed() -> AccountKey {
        AccountKey::from_parts(&hex(PRIVATE), &hex(PUBLIC)).unwrap()
    }

    /// The vectors of RFC 4648 section 10, in the URL alphabet and without padding.
    #[test]
    fn base64url_follows_rfc_4648() {
        for (input, output) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url(input.as_bytes()), output);
        }
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    /// The thumbprint of the fixed key equals the one `jq -cS` and `openssl dgst -sha256` made from
    /// the same JWK.
    #[test]
    fn the_thumbprint_matches_openssl_and_jq() {
        let key = fixed();
        assert_eq!(
            key.jwk(),
            r#"{"crv":"P-256","kty":"EC","x":"XVYcQtJvjulV01M8EcwxLzdGk1mLfv8z7WsYTQjBtGY","y":"aDz2ZIRJakgSV8YKO-iNVhZgekpIkG-XV5uClrxTCZ0"}"#
        );
        assert_eq!(
            key.thumbprint(),
            "QjDP0FWh952EF40bmXYMXM556ZDJiKxwrdiuItSbFDE"
        );
        assert_eq!(
            key.key_authorization("token-1"),
            "token-1.QjDP0FWh952EF40bmXYMXM556ZDJiKxwrdiuItSbFDE"
        );
    }

    fn decode(text: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut bits = 0u32;
        let mut count = 0;
        let mut out = Vec::new();
        for byte in text.bytes() {
            let value = ALPHABET.iter().position(|letter| *letter == byte).unwrap() as u32;
            bits = (bits << 6) | value;
            count += 6;
            if count >= 8 {
                count -= 8;
                out.push((bits >> count) as u8);
            }
        }
        out
    }

    /// A signed body has the three members, a protected header with `alg`, `nonce`, `url` and the
    /// signer, and a signature that the public key verifies over `protected.payload`.
    #[test]
    fn a_signed_request_verifies_and_names_its_signer() {
        let key = fixed();
        for (signer, payload) in [
            (Signer::Jwk, br#"{"termsOfServiceAgreed":true}"#.as_slice()),
            (Signer::Kid("https://ca.test/acct/1"), b"".as_slice()),
        ] {
            let body = key
                .sign("https://ca.test/new", "nonce-1", signer, payload)
                .unwrap();
            let body: serde_json::Value = serde_json::from_str(&body).unwrap();
            let protected = body["protected"].as_str().unwrap();
            let encoded = body["payload"].as_str().unwrap();
            let signature = decode(body["signature"].as_str().unwrap());
            assert_eq!(signature.len(), 64, "R and S, 32 octets each");
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, hex(PUBLIC))
                .verify(format!("{protected}.{encoded}").as_bytes(), &signature)
                .expect("the public key verifies the signature");

            assert_eq!(decode(encoded), payload);
            let header: serde_json::Value = serde_json::from_slice(&decode(protected)).unwrap();
            assert_eq!(header["alg"], "ES256");
            assert_eq!(header["nonce"], "nonce-1");
            assert_eq!(header["url"], "https://ca.test/new");
            match signer {
                Signer::Jwk => {
                    assert_eq!(
                        header["jwk"]["x"],
                        "XVYcQtJvjulV01M8EcwxLzdGk1mLfv8z7WsYTQjBtGY"
                    );
                    assert!(header.get("kid").is_none());
                }
                Signer::Kid(account) => {
                    assert_eq!(header["kid"], account);
                    assert!(header.get("jwk").is_none());
                }
            }
        }
    }

    /// A key that `generate` made reads back from its PKCS #8 document, with the same thumbprint.
    #[test]
    fn a_generated_key_reads_back() {
        let (key, pkcs8) = AccountKey::generate().unwrap();
        let read = AccountKey::from_pkcs8(&pkcs8).unwrap();
        assert_eq!(key.thumbprint(), read.thumbprint());
        assert_eq!(
            AccountKey::from_pkcs8(b"not a key").unwrap_err(),
            JwsError::KeyRejected
        );
    }
}
