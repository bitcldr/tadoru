// The name that a user types, as the ASCII name that the server takes. The
// cache page and the search of the lists use it. It gives no words: a page
// that gets a refusal gives its own words.

export type AsciiName = { ok: true; name: string } | { ok: false }

// The name of the root of DNS.
export const ROOT = "."

// The longest name of DNS (RFC 1035), in octets, with no trailing dot.
export const MAX_NAME = 253

// The longest label of DNS (RFC 1035), in octets.
const MAX_LABEL = 63

const INVALID: AsciiName = { ok: false }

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
