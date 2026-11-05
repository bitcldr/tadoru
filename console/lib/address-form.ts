// The check of an IP address, and one form for each IP address. The query
// log and the search of the lists check an address with isAddress before a
// read. The devices page uses addressForm to find the address of the read
// that an address of clients.toml names (docs/03-filter/03-devices.md).

const IPV4_TEXT = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/

// Each part of an IPv6 address is one to four hex digits. One `::` stands for
// one or more parts of zero. The last two parts can be an IPv4 address, only
// at the end of the text, so never before the `::`.
function isIpv6(text: string): boolean {
  const halves = text.split("::")
  if (halves.length > 2) {
    return false
  }
  const parts = halves.flatMap((half) => (half === "" ? [] : half.split(":")))
  const last = halves.at(-1) === "" ? -1 : parts.length - 1
  let count = 0
  for (const [index, part] of parts.entries()) {
    if (index === last && IPV4_TEXT.test(part)) {
      count += 2
    } else if (/^[\da-f]{1,4}$/i.test(part)) {
      count += 1
    } else {
      return false
    }
  }
  return halves.length === 2 ? count < 8 : count === 8
}

// Whether `text` is one IPv4 or IPv6 address, which the server takes as
// `client`. A zone, a port, a prefix and a space are not part of an address.
export function isAddress(text: string): boolean {
  return IPV4_TEXT.test(text) || (text.includes(":") && isIpv6(text))
}

// The form of an IPv6 address is its eight groups in lower case, with no
// leading zeros and no `::`, and an IPv4 address inside it as two groups. An
// IPv4 address stays as it is. A text that is no IPv6 address only takes
// lower case, so it still equals the same text.
export function addressForm(text: string): string {
  const lower = text.trim().toLowerCase()
  if (!lower.includes(":")) return lower
  return ipv6Groups(lower)?.join(":") ?? lower
}

// Whether an address lies inside a subnet of its own family, such as 192.168.20.7 in
// 192.168.20.0/24. A subnet with no prefix length, a length out of range, another family and a
// text that is no address give false. The query log uses it to tell whether the own address of a
// device picks it.
export function inSubnet(address: string, subnet: string): boolean {
  const [base = "", length = "", ...rest] = subnet.trim().split("/")
  if (rest.length > 0 || !/^\d{1,3}$/.test(length) || !isAddress(address.trim()) || !isAddress(base)) return false
  const bits = (text: string) => (text.includes(":") ? ipv6Bits(text) : ipv4Bits(text))
  const wanted = bits(base)
  const own = bits(address.trim())
  const prefix = Number(length)
  if (wanted === null || own === null || wanted.length !== own.length || prefix > wanted.length) return false
  return own.slice(0, prefix) === wanted.slice(0, prefix)
}

function ipv4Bits(text: string): string | null {
  const four = IPV4.exec(text)
  return four
    ? four
        .slice(1)
        .map((byte) => Number(byte).toString(2).padStart(8, "0"))
        .join("")
    : null
}

function ipv6Bits(text: string): string | null {
  const groups = ipv6Groups(text.toLowerCase())
  return groups ? groups.map((group) => Number.parseInt(group, 16).toString(2).padStart(16, "0")).join("") : null
}

const GROUP = /^[0-9a-f]{1,4}$/
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/

// The eight groups of an IPv6 address, or null where the text is none.
function ipv6Groups(text: string): string[] | null {
  const halves = text.split("::")
  if (halves.length > 2) return null
  const parts = halves.map((half) => (half === "" ? [] : half.split(":")))
  const last = parts[parts.length - 1] ?? []
  const tail = last[last.length - 1]
  if (tail !== undefined && tail.includes(".")) {
    const four = IPV4.exec(tail)
    const bytes = four ? four.slice(1).map(Number) : []
    if (bytes.length !== 4 || bytes.some((byte) => byte > 255)) return null
    const [a = 0, b = 0, c = 0, d = 0] = bytes
    last.splice(last.length - 1, 1, ((a << 8) | b).toString(16), ((c << 8) | d).toString(16))
  }
  const groups = parts.flat()
  if (!groups.every((group) => GROUP.test(group))) return null
  const head = parts[0] ?? []
  if (parts.length === 1) return groups.length === 8 ? groups.map(trimmed) : null
  const missing = 8 - groups.length
  if (missing < 1) return null
  return [...head, ...Array<string>(missing).fill("0"), ...last].map(trimmed)
}

function trimmed(group: string): string {
  return Number.parseInt(group, 16).toString(16)
}
