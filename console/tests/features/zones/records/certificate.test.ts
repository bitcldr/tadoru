// The data of a TLSA record from a certificate or a public key in PEM form.
// The expected hex comes from openssl, so the test does not trust the code
// that it tests. The key is an EC key of P-256, made once and not kept:
//
//   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
//   openssl req -new -x509 -key key.pem -subj "/CN=www.home.arpa" -days 3650 -set_serial 1 -out cert.pem
//   openssl pkey -in key.pem -pubout -out pub.pem
//   openssl req -new -key key.pem -subj "/CN=old.home.arpa" -out v1.csr
//   /usr/bin/openssl x509 -req -in v1.csr -signkey key.pem -days 3650 -set_serial 2 -out v1.pem
//
// The last command is LibreSSL of macOS, which writes a certificate with no
// version field. OpenSSL 3 and later always write the version. Each hash
// below comes from the certificate of this file again:
//
//   openssl x509 -in cert.pem -outform DER | openssl dgst -sha256          (selector 0)
//   openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER \
//     | openssl dgst -sha256                                               (selector 1)
//
// and the same with -sha512, and with v1.pem.
import assert from "node:assert/strict"
import { test } from "node:test"

import {
  associationData,
  type Digest,
  isPem,
  PEM_LIMIT,
  pemBlocks,
  spkiOf,
  withMade,
} from "../../../../features/zones/records/certificate.ts"

const CERT = `-----BEGIN CERTIFICATE-----
MIIBUTCB96ADAgECAgEBMAoGCCqGSM49BAMCMBgxFjAUBgNVBAMMDXd3dy5ob21l
LmFycGEwHhcNMjYxMDI3MjMxOTEwWhcNMzYxMDI0MjMxOTEwWjAYMRYwFAYDVQQD
DA13d3cuaG9tZS5hcnBhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEk6Jr9muh
quCjTCkQ50kIhF0qUKDi08UKGl9oFkZSB0/FcIHztCbTlYj5IMrSiLjcl9JoCvE+
HPWutVDCg64apqMyMDAwHQYDVR0OBBYEFKcyKcluWa7XE1N4qSi3li2SKyoeMA8G
A1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSQAwRgIhAMJW5DN9T/dSM+lzNN/f
hlY7/e+Isn4mRmC8BpqDxFCHAiEAlz9aSzsRcf/q5JewV7bl7/khiJswebzYPV+C
gUx4Fw8=
-----END CERTIFICATE-----
`

const V1 = `-----BEGIN CERTIFICATE-----
MIIBFTCBvQIBAjAJBgcqhkjOPQQBMBgxFjAUBgNVBAMMDW9sZC5ob21lLmFycGEw
HhcNMjYxMDI3MjMxOTE2WhcNMzYxMDI0MjMxOTE2WjAYMRYwFAYDVQQDDA1vbGQu
aG9tZS5hcnBhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEk6Jr9muhquCjTCkQ
50kIhF0qUKDi08UKGl9oFkZSB0/FcIHztCbTlYj5IMrSiLjcl9JoCvE+HPWutVDC
g64apjAJBgcqhkjOPQQBA0gAMEUCIE9QHHOGGZhgfY4zuIMKX/jyUBBj0QlHtmmM
4xZO6tLfAiEApYiBKGb42HYrvOuMOJaFDB/Y5iDIvRI0OAygMfnlQ3Q=
-----END CERTIFICATE-----
`

const PUB = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEk6Jr9muhquCjTCkQ50kIhF0qUKDi
08UKGl9oFkZSB0/FcIHztCbTlYj5IMrSiLjcl9JoCvE+HPWutVDCg64apg==
-----END PUBLIC KEY-----
`

// The DER of the public key: `openssl pkey -in pub.pem -pubin -outform DER | xxd -p`.
const SPKI =
  "3059301306072A8648CE3D020106082A8648CE3D0301070342000493A26BF66BA1AAE0A34C2910E74908845D2A50A0E2D3C50A1A5F68164652074FC57081F3B426D39588F920CAD288B8DC97D2680AF13E1CF5AEB550C283AE1AA6"
const SPKI_256 = "D8B963DFFA93B098CFA801007447838732362BB4131413653D13430A305B1863"
const SPKI_512 =
  "31DAA958C425DF0BB2EEA8192024CD13E161B8B1BE46ADE7B4198BE742A61A44E904F4AA2B96C1D62AF84339C3AD3FE340FE8281E6935C98735100E0140DB2B9"
const CERT_256 = "1356D6A9C161129FFF2E8461682D76B1CAEA84826EF5ABC711AD74ABC63E8CC7"
const CERT_512 =
  "12EC26C4997B239FC8D2012629577414ADD493234B34A6CBA26FEA829F68634A2DFCB00D056316668E55BF0133A52000C709C03D0C97E53BAFE90508320DBC27"
const V1_256 = "070B128CBA70C8A12E46E0E6D29C162363F3A39BA99BA3E96671C5967B44D0B1"

const DIGEST: Digest = globalThis.crypto.subtle

// The hex of bytes, and the DER of a PEM text in hex, by the decoder of Node
// rather than the code under test.
const hexOf = (bytes: Uint8Array | null | undefined) =>
  Buffer.from(bytes ?? [])
    .toString("hex")
    .toUpperCase()
const derHex = (pem: string) => hexOf(Buffer.from(pem.replace(/-----[^-]+-----/g, ""), "base64"))

// A PUBLIC KEY block of the bytes of the hex.
const publicKey = (hex: string) =>
  `-----BEGIN PUBLIC KEY-----\n${Buffer.from(hex, "hex").toString("base64")}\n-----END PUBLIC KEY-----`

const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"))
const certDer = () => bytes(derHex(CERT))

// The hex, or the key of the problem. A `digest` of null stands for a page
// with no Web Crypto.
async function made(text: string, selector: string, matching: string, digest: Digest | null = DIGEST) {
  const result = await associationData(text, selector, matching, digest ?? undefined)
  return result.kind === "data" ? result.hex : result.phrase.key
}

test("a certificate gives the hex that openssl gives, for each selector and matching type", async () => {
  assert.equal(await made(CERT, "0", "0"), derHex(CERT))
  assert.equal(await made(CERT, "0", "1"), CERT_256)
  assert.equal(await made(CERT, "0", "2"), CERT_512)
  assert.equal(await made(CERT, "1", "0"), SPKI)
  assert.equal(await made(CERT, "1", "1"), SPKI_256)
  assert.equal(await made(CERT, "1", "2"), SPKI_512)
})

test("a certificate with no version field gives its SPKI", async () => {
  assert.equal(await made(V1, "1", "1"), SPKI_256)
  assert.equal(await made(V1, "0", "1"), V1_256)
})

test("a public key in PEM form is the SPKI, and has no whole certificate", async () => {
  assert.equal(await made(PUB, "1", "0"), SPKI)
  assert.equal(await made(PUB, "1", "1"), SPKI_256)
  for (const matching of ["0", "1", "2"]) assert.equal(await made(PUB, "0", matching), "zones.fields.pemKey")
})

test("text around the block, line ends of Windows and indents read", async () => {
  const pasted = `subject=CN=www.home.arpa\r\n${CERT.replaceAll("\n", "\r\n  ")}trailing words`
  assert.equal(await made(pasted, "1", "1"), SPKI_256)
})

test("the first certificate gives the data, and a private key anywhere gives pemPrivate", async () => {
  assert.equal(await made(CERT + V1, "0", "1"), CERT_256)
  assert.equal(await made(V1 + CERT, "0", "1"), V1_256)
  // As the server reads a file: blocks of other labels before the first
  // certificate are left out, and so is a public key beside a certificate.
  assert.equal(await made(PUB + CERT, "0", "1"), CERT_256)
  const parameters = "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n"
  assert.equal(await made(parameters + CERT, "0", "1"), CERT_256)
  const request = CERT.replaceAll("CERTIFICATE", "CERTIFICATE REQUEST")
  assert.equal(await made(request + V1, "0", "1"), V1_256)
  // A broken block after the first is left out, as the rest of the chain is.
  assert.equal(await made(`${CERT}-----BEGIN CERTIFICATE-----\n!!`, "0", "1"), CERT_256)
  for (const label of ["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"]) {
    const key = `-----BEGIN ${label}-----\nMHcCAQEEIA==\n-----END ${label}-----\n`
    assert.equal(await made(key, "1", "1"), "zones.fields.pemPrivate", label)
    assert.equal(await made(CERT + key, "1", "1"), "zones.fields.pemPrivate", label)
  }
})

test("broken base64, broken DER and other labels give pemBad", async () => {
  const body = CERT.split("\n").slice(1, -2).join("\n")
  const broken = [
    "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
    CERT.replace("-----END CERTIFICATE-----", ""),
    CERT.replace("-----END CERTIFICATE-----", "-----END PUBLIC KEY-----"),
    CERT.replace("MIIBUTCB", "MIIB*TCB"),
    CERT.replace("gUx4Fw8=", "gUx4Fw8"),
    CERT.replace("gUx4Fw8=", "gUx4Fw=8"),
    CERT.replace(body, body.slice(0, 64)),
    CERT.replaceAll("CERTIFICATE", "CERTIFICATE REQUEST"),
    CERT.replaceAll("CERTIFICATE", "TRUSTED CERTIFICATE").replace("gUx4Fw8=", "gUx4Fw8AAAAA"),
    PUB.replaceAll("PUBLIC KEY", "RSA PUBLIC KEY").replace("MFkw", "MFow"),
    PUB.replace("MFkw", "MFow"),
    publicKey(SPKI.replace("0342", "0442")),
    // A length under 128 in the long form, which DER does not write.
    publicKey(`308159${SPKI.slice(4)}`),
  ]
  for (const text of broken) assert.equal(await made(text, "1", "0"), "zones.fields.pemBad", text)
})

test("a paste longer than PEM_LIMIT gives pemBad, before any walk", async () => {
  assert.equal(await made(CERT.padEnd(PEM_LIMIT), "1", "1"), SPKI_256)
  assert.equal(await made(CERT.padEnd(PEM_LIMIT + 1), "1", "1"), "zones.fields.pemBad")
})

test("a digest that the browser refuses gives noHash, so the field does not wait", async () => {
  const refused: Digest = { digest: () => Promise.reject(new Error("refused")) }
  assert.equal(await made(CERT, "1", "1", refused), "zones.fields.noHash")
  assert.equal(await made(CERT, "1", "0", refused), SPKI)
})

test("with no Web Crypto, Full works and a hash gives noHash", async () => {
  assert.equal(await made(CERT, "0", "0", null), derHex(CERT))
  assert.equal(await made(CERT, "1", "0", null), SPKI)
  assert.equal(await made(CERT, "1", "1", null), "zones.fields.noHash")
  assert.equal(await made(PUB, "1", "2", null), "zones.fields.noHash")
  // A refusal of the PEM comes first, because a hash would not help it.
  assert.equal(await made(PUB, "0", "1", null), "zones.fields.pemKey")
})

test("isPem finds the start of a block, and hex is not PEM", () => {
  assert.ok(isPem(CERT))
  assert.ok(isPem(`  ${PUB}`))
  assert.ok(!isPem("DD:6D:23:ED"))
  assert.ok(!isPem(""))
})

test("pemBlocks reads each block with its label, and null bytes for broken base64", () => {
  const blocks = pemBlocks(`${CERT}junk\n${PUB}-----BEGIN X-----\n!!\n-----END X-----`)
  assert.deepEqual(
    blocks.map((block) => block.label),
    ["CERTIFICATE", "PUBLIC KEY", "X"],
  )
  assert.equal(hexOf(blocks[0]?.der), derHex(CERT))
  assert.equal(blocks[2]?.der, null)
  assert.deepEqual(pemBlocks("no blocks here"), [])
})

test("spkiOf walks the DER of a certificate to its SubjectPublicKeyInfo", () => {
  assert.equal(hexOf(spkiOf(certDer())), SPKI)
  assert.equal(hexOf(spkiOf(bytes(derHex(V1)))), SPKI)
})

test("spkiOf gives null, and never throws, for bytes of another shape", () => {
  const der = certDer()
  const cases: [string, Uint8Array][] = [
    ["empty", new Uint8Array()],
    ["one byte", bytes("30")],
    ["the SPKI alone", bytes(SPKI)],
    ["a byte after the end", Uint8Array.from([...der, 0])],
    ["indefinite length", Uint8Array.from([0x30, 0x80, ...der.slice(4)])],
    ["a length of five bytes", bytes("3085000000015100")],
    ["a long length with a leading zero", Uint8Array.from([0x30, 0x83, 0x00, ...der.slice(2)])],
    ["a long length under 128", bytes("30810130")],
    ["a high tag number", bytes("1F8101")],
  ]
  // Every cut of the certificate is too short for its own lengths.
  for (let end = 0; end < der.length; end += 7) cases.push([`cut at ${end}`, der.slice(0, end)])
  // Each byte flipped in turn never throws, whatever it gives.
  for (let at = 0; at < der.length; at++) {
    const flipped = der.slice()
    flipped[at] = (flipped[at] ?? 0) ^ 0xff
    assert.doesNotThrow(() => spkiOf(flipped), `flip at ${at}`)
  }
  for (const [name, input] of cases) assert.equal(spkiOf(input), null, name)
})

test("withMade takes a result only while the field still has its inputs", () => {
  const form = { association: CERT, selector: "1", matching: "1", made: { kind: "waiting" as const } }
  const result = { kind: "data" as const, hex: SPKI_256 }
  assert.deepEqual(withMade(form, form, result), { ...form, made: result })
  assert.equal(withMade({ ...form, matching: "2" }, form, result), null)
  assert.equal(withMade({ ...form, selector: "0" }, form, result), null)
  assert.equal(withMade({ ...form, association: PUB }, form, result), null)
})
