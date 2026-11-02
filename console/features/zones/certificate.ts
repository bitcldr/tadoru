// The data of a TLSA record from a certificate or a public key in PEM form
// (03-record-fields.md, "A TLSA record from a certificate"). The PEM text
// never leaves the browser. Only the hex that these functions make goes in
// the line of the record.
import type { Phrase } from "../../lib/phrase.ts"

// One block of PEM text: its label, such as CERTIFICATE, and its bytes in
// DER, or null where its base64 is broken or it has no end.
export type PemBlock = { label: string; der: Uint8Array<ArrayBuffer> | null }

// The data that the console makes for the field, or the reason it cannot.
export type Association = { kind: "data"; hex: string } | { kind: "problem"; phrase: Phrase }

// Certificate data from PEM text: the data or its problem, or still to come.
export type Made = Association | { kind: "waiting" }

// The digest of Web Crypto. A browser gives it only in a secure context:
// HTTPS, or localhost. Over plain HTTP it is undefined.
export type Digest = Pick<SubtleCrypto, "digest">

// The longest text that the field reads, in characters. A chain of a few
// certificates is far less, and a longer paste costs the page a slow walk.
export const PEM_LIMIT = 64 * 1024

const BEGIN = /-----BEGIN ([^\r\n-]*)-----/g
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

const SEQUENCE = 0x30
const INTEGER = 0x02
const BIT_STRING = 0x03
// The [0] EXPLICIT version of tbsCertificate, left out in a version 1 certificate.
const VERSION = 0xa0

// True where the text holds the start of a PEM block, so the field reads it
// as PEM rather than hex.
export function isPem(text: string): boolean {
  return text.includes("-----BEGIN ")
}

// Each block of the text, in order. The text around the blocks is left out,
// such as the subject line that openssl prints before a certificate.
export function pemBlocks(text: string): PemBlock[] {
  const blocks: PemBlock[] = []
  for (const begin of text.matchAll(BEGIN)) {
    const label = begin[1] ?? ""
    const start = begin.index + begin[0].length
    const end = text.indexOf(`-----END ${label}-----`, start)
    const body = end < 0 ? null : text.slice(start, end).replace(/\s/g, "")
    blocks.push({ label, der: body === null ? null : base64Bytes(body) })
  }
  return blocks
}

// The SubjectPublicKeyInfo of the DER of a certificate: the seventh part of
// tbsCertificate, or the sixth where the certificate has no version. Null
// for bytes that do not have that shape. It never throws.
export function spkiOf(der: Uint8Array): Uint8Array<ArrayBuffer> | null {
  const certificate = element(der, 0, der.length)
  if (certificate?.tag !== SEQUENCE || certificate.next !== der.length) return null
  const tbs = element(der, certificate.start, certificate.next)
  if (tbs?.tag !== SEQUENCE) return null
  let at = tbs.start
  const version = element(der, at, tbs.next)
  if (version?.tag === VERSION) at = version.next
  // The serial number, the signature, the issuer, the validity and the
  // subject come before the SPKI.
  for (const tag of [INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE]) {
    const part = element(der, at, tbs.next)
    if (part?.tag !== tag) return null
    at = part.next
  }
  const spki = element(der, at, tbs.next)
  if (spki === null) return null
  const bytes = der.slice(at, spki.next)
  return isSpki(bytes) ? bytes : null
}

// The hex of the data of a TLSA record from PEM text, with the selector (0
// the whole certificate, 1 its public key) and the matching type (0 Full, 1
// SHA-256, 2 SHA-512). `digest` is `globalThis.crypto?.subtle`, so a test
// gives its own.
export async function associationData(
  text: string,
  selector: string,
  matching: string,
  digest: Digest | undefined,
): Promise<Association> {
  if (text.length > PEM_LIMIT) return problem("zones.fields.pemBad")
  const blocks = pemBlocks(text)
  // Nothing of a private key goes anywhere.
  if (blocks.some((block) => block.label.includes("PRIVATE"))) return problem("zones.fields.pemPrivate")
  // The first certificate, as the server takes it: in a chain, it is the
  // certificate of the server. Blocks of other labels, such as EC PARAMETERS,
  // are left out. With no certificate, the first public key.
  const block =
    blocks.find((each) => each.label === "CERTIFICATE") ?? blocks.find((each) => each.label === "PUBLIC KEY")
  if (block === undefined || block.der === null) return problem("zones.fields.pemBad")
  let bytes: Uint8Array<ArrayBuffer>
  if (block.label === "PUBLIC KEY") {
    if (!isSpki(block.der)) return problem("zones.fields.pemBad")
    if (selector === "0") return problem("zones.fields.pemKey")
    bytes = block.der
  } else {
    const spki = spkiOf(block.der)
    if (spki === null) return problem("zones.fields.pemBad")
    bytes = selector === "0" ? block.der : spki
  }
  if (matching === "0") return { kind: "data", hex: hexOf(bytes) }
  if (digest === undefined) return problem("zones.fields.noHash")
  try {
    const hash = await digest.digest(matching === "1" ? "SHA-256" : "SHA-512", bytes)
    return { kind: "data", hex: hexOf(new Uint8Array(hash)) }
  } catch {
    // A browser can refuse the digest, so the field never waits for ever.
    return problem("zones.fields.noHash")
  }
}

// The inputs of the field that make the data.
type Inputs = { association: string; selector: string; matching: string }

// The form with the result, or null where the field no longer has the
// inputs that made it. So an older result never replaces a newer one.
export function withMade<F extends Inputs & { made: unknown }>(form: F, inputs: Inputs, made: Association): F | null {
  const same =
    form.association === inputs.association && form.selector === inputs.selector && form.matching === inputs.matching
  return same ? { ...form, made } : null
}

function problem(key: string): Association {
  return { kind: "problem", phrase: { key, values: {} } }
}

function hexOf(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase()
}

function base64Bytes(text: string): Uint8Array<ArrayBuffer> | null {
  if (text === "" || !BASE64.test(text)) return null
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0))
}

// A SubjectPublicKeyInfo: a SEQUENCE that holds the SEQUENCE of its
// algorithm and the BIT STRING of its key, and nothing after them.
function isSpki(der: Uint8Array): boolean {
  const outer = element(der, 0, der.length)
  if (outer?.tag !== SEQUENCE || outer.next !== der.length) return false
  const algorithm = element(der, outer.start, outer.next)
  if (algorithm?.tag !== SEQUENCE) return false
  const key = element(der, algorithm.next, outer.next)
  return key?.tag === BIT_STRING && key.next === outer.next
}

// The DER element at `at`, which must end by `end`: its tag, the start of
// its content, and where the next element starts. Null where the bytes
// break a rule of DER or run past `end`.
function element(der: Uint8Array, at: number, end: number): { tag: number; start: number; next: number } | null {
  if (at + 2 > end) return null
  const tag = der[at] ?? 0
  const first = der[at + 1] ?? 0
  // A tag number of 31 or more takes more bytes, and no part of a
  // certificate that this walk reads has one.
  if ((tag & 0x1f) === 0x1f) return null
  let start = at + 2
  let length = first
  if (first >= 0x80) {
    // 0x80 is the indefinite length, which DER does not have. A length of
    // more than 4 bytes is past any certificate.
    const count = first & 0x7f
    if (count === 0 || count > 4 || start + count > end || der[start] === 0) return null
    length = 0
    for (let index = 0; index < count; index++) length = length * 256 + (der[start + index] ?? 0)
    // DER writes a length under 128 in the short form.
    if (length < 0x80) return null
    start += count
  }
  if (length > end - start) return null
  return { tag, start, next: start + length }
}
