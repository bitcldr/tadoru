// The checks of a value of record data that more than one type shares: an
// address and base64, as the server reads and writes them. This file imports
// no other file of the feature, so each file of the feature can import it.
import type { Phrase } from "../../../lib/phrase.ts"

// An IPv4 address as the server reads it: four numbers, each 0 to 255, with
// no leading zero. ipv4 of records-draft.ts is looser, because it compares.
export function strictIpv4(text: string): string | null {
  const parts = text.split(".")
  if (parts.length !== 4) return null
  return parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255) ? text : null
}

// The canonical form of an IPv6 address, from the parser of URLs.
export function ipv6(text: string): string | null {
  if (!/^[0-9a-f:.]+$/i.test(text)) return null
  try {
    return new URL(`http://[${text}]/`).hostname
  } catch {
    return null
  }
}

// An IPv6 address as the server writes it, or null: the form of RFC 5952,
// and an IPv4-mapped address with its last four bytes in dots, as Ipv6Addr
// of Rust writes it.
export function serverIpv6(text: string): string | null {
  const canonical = ipv6(text)?.replace(/^\[|\]$/g, "")
  if (canonical === undefined) return null
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canonical)
  if (mapped === null) return canonical
  const [high, low] = [Number.parseInt(mapped[1] ?? "", 16), Number.parseInt(mapped[2] ?? "", 16)]
  return `::ffff:${[high >> 8, high & 0xff, low >> 8, low & 0xff].join(".")}`
}

// Base64 as the server reads it (base64::read): whole groups of four, at
// most two "=" and only at the end, and zero in the bits that the "=" pad.
// The last rule has its own error, because an encoder never breaks it.
export function base64Error(text: string): Phrase | null {
  const padding = /=*$/.exec(text)?.[0].length ?? 0
  const body = text.slice(0, text.length - padding)
  if (text.length % 4 !== 0 || padding > 2 || !/^[A-Za-z0-9+/]*$/.test(body)) return phrase("zones.fields.base64Bad")
  const last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".indexOf(body.slice(-1))
  return padding === 0 || (last & (padding === 1 ? 0b11 : 0b1111)) === 0 ? null : phrase("zones.fields.base64Pad")
}

function phrase(key: string): Phrase {
  return { key, values: {} }
}
