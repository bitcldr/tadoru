// The name that a user types, as the ASCII name that the server takes, and
// the labels of a name that the server wrote. The cache page and the search
// of the lists use them. They give no words: a page that gets a refusal
// gives its own words.

export type AsciiName = { ok: true; name: string } | { ok: false }

// The name of the root of DNS.
export const ROOT = "."

// The longest name of DNS (RFC 1035), in octets, with no trailing dot.
export const MAX_NAME = 253

// The longest label of DNS (RFC 1035), in octets.
const MAX_LABEL = 63

// The longest name of DNS (RFC 1035), in the octets of the wire form: one
// octet for the length of each label, the octets of the label, and the octet
// of the root. A name with no escape takes one octet per character of its
// text, and the wire form adds the length octet of the first label and the
// octet of the root, so MAX_NAME characters of text are these 255 octets.
const MAX_WIRE = 255

const INVALID: AsciiName = { ok: false }

// The labels of a name in the text form of DNS, in the order of the text:
// the first label first, the last label last. The root has no label.
export type NameLabels = { ok: true; labels: readonly string[] } | { ok: false }

const NO_LABELS: NameLabels = { ok: true, labels: [] }
const NOT_A_NAME: NameLabels = { ok: false }

// A digit, and the three digits of a byte escape.
const DIGIT = /^[0-9]$/
const BYTE_DIGITS = /^[0-9]{3}$/

// The labels of a name in the text form of RFC 1035 section 5.1, which is
// what the server writes. A backslash escapes the character after it: `\.`
// is a dot inside a label, `\\` is a backslash, `\DDD` with three digits is
// the byte DDD, and `\q` is the letter `q`. A dot that no backslash escapes
// ends a label, and one trailing dot ends the name. Each label keeps the
// text as it came, escapes included, so the labels joined with dots are the
// name again.
//
// `ok: false` for text that the text form does not allow: no label at all,
// an empty label where the text is not the root, a backslash with nothing
// after it, a byte escape that is not three digits or is over 255, a label
// of more than 63 octets, and a name of more than 255 octets. The octets are
// those of the wire form, where each escape is the one byte it stands for,
// so a name of escapes is longer in characters than in octets.
export function nameLabels(text: string): NameLabels {
  if (text === ROOT) {
    return NO_LABELS
  }
  const labels: string[] = []
  // The octets of the whole name. It starts at the octet of the root, and
  // each label adds the octet of its length and its own octets.
  let octets = 1
  let label = 0
  let start = 0
  let at = 0
  while (at < text.length) {
    const char = text[at]
    if (char === ".") {
      if (label === 0) {
        return NOT_A_NAME
      }
      labels.push(text.slice(start, at))
      octets += 1 + label
      label = 0
      at += 1
      start = at
      continue
    }
    if (char === "\\") {
      const next = text[at + 1]
      if (next === undefined) {
        return NOT_A_NAME
      }
      if (DIGIT.test(next)) {
        const digits = text.slice(at + 1, at + 4)
        if (!BYTE_DIGITS.test(digits) || Number(digits) > 255) {
          return NOT_A_NAME
        }
        at += 4
      } else {
        at += 2
      }
    } else {
      at += 1
    }
    label += 1
    if (label > MAX_LABEL) {
      return NOT_A_NAME
    }
  }
  // Text that ends in a dot ended its last label there. Any other text has
  // one label left, the one it ends in.
  if (label > 0) {
    labels.push(text.slice(start))
    octets += 1 + label
  }
  if (labels.length === 0 || octets > MAX_WIRE) {
    return NOT_A_NAME
  }
  return { ok: true, labels }
}

// Characters that make the URL API cut the host or decode it, such as a
// path, a port, a user or a percent sign. A name with one is refused.
const CUTS_THE_HOST = /[\s/?#@:\\[\]%]/

// A last label that the URL API reads as a part of an IPv4 address: digits
// only, or "0x" and hex digits.
const NUMBER_LABEL = /^(\d+|0x[0-9a-f]*)$/i

// The name that the user typed, as the ASCII name that the server takes. A
// Unicode label becomes its A-label with the URL API. The root and a
// trailing dot stay. A last label of digits only is refused, because the URL
// API reads the host as an IPv4 address and can change it.
export function toAsciiName(text: string): AsciiName {
  const typed = text.trim()
  if (typed === ROOT) {
    return { ok: true, name: ROOT }
  }
  const dotted = typed.endsWith(".")
  const bare = dotted ? typed.slice(0, -1) : typed
  if (bare === "" || CUTS_THE_HOST.test(bare) || NUMBER_LABEL.test(bare.split(".").at(-1) ?? "")) {
    return INVALID
  }
  let host: string
  try {
    host = new URL(`http://${bare}`).hostname
  } catch {
    return INVALID
  }
  const labels = host.split(".")
  if (host.length > MAX_NAME || labels.some((label) => label === "" || label.length > MAX_LABEL)) {
    return INVALID
  }
  return { ok: true, name: dotted ? `${host}.` : host }
}
