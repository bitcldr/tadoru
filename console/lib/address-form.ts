// One form for each IP address, so two texts of the same address compare
// equal. The devices page uses it to find the address of the read that an
// address of clients.toml names (docs/03-filter/03-devices.md).

// The form of an IPv6 address is its eight groups in lower case, with no
// leading zeros and no `::`, and an IPv4 address inside it as two groups. An
// IPv4 address stays as it is. A text that is no IPv6 address only takes
// lower case, so it still equals the same text.
export function addressForm(text: string): string {
  const lower = text.trim().toLowerCase()
  if (!lower.includes(":")) return lower
  return ipv6Groups(lower)?.join(":") ?? lower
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
