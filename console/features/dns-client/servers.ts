// The known servers that the field "Server" of the DNS client offers: the public services of three
// providers, and the DNS listeners of this node. The design, with the source of each address, name
// and path, is in docs/07-parity/04-tools.md, under "The known servers". This file gives keys of
// common.json and no English.
import type { DnsClientTransport } from "../../lib/api/dns-client.ts"
import type { NodeSettings } from "../../lib/api/settings.ts"

// The providers, in the order of the list.
export type Provider = "cloudflare" | "quad9" | "google" | "local"

// What a service does, as a key of dnsClient.servers.does.
export type Does = "open" | "malware" | "family" | "secure" | "noBlocking" | "secureSubnet" | "openSubnet" | "local"

// One entry of the list: the text that it puts in "Server", its transport and its port.
export type KnownServer = { server: string; transport: DnsClientTransport; port: number; does: Does }

// A group of the list. Base UI reads the entries of a group from `items`.
export type ServerGroup = { provider: Provider; items: readonly KnownServer[] }

// The port of each transport where the text names none.
export const DEFAULT_PORTS: Readonly<Record<DnsClientTransport, number>> = {
  udp: 53,
  tcp: 53,
  tls: 853,
  https: 443,
  h3: 443,
  quic: 853,
}

// The path of DoH and DoH3 of the public services.
const DOH_PATH = "/dns-query"

// Whether an address is IPv6, which goes in brackets before a port.
const isSix = (address: string) => address.includes(":")

// The text of an entry, in the forms that the server reads (manual/server/dns-client.md of the server, "Ask
// a server"). A plain or TCP entry names its port only where it is not 53. An encrypted entry names
// the name of the certificate, its port where it is not the default, the path of DoH, and the
// address in parentheses, so the query goes to that address alone.
export function serverText(transport: DnsClientTransport, address: string, port: number, name = "", path = ""): string {
  const portPart = port === DEFAULT_PORTS[transport] ? "" : `:${port}`
  switch (transport) {
    case "udp":
    case "tcp": {
      const scheme = transport === "tcp" ? "tcp://" : ""
      const host = portPart !== "" && isSix(address) ? `[${address}]` : address
      return `${scheme}${host}${portPart}`
    }
    case "tls":
    case "quic":
      return `${transport}://${name}${portPart} (${address})`
    case "https":
    case "h3":
      return `${transport}://${name}${portPart}${path} (${address})`
  }
}

// One public service: its addresses, the name of its certificate, the host of its DoH, and the
// transports that its provider states on its own pages.
type Service = {
  does: Does
  addresses: readonly string[]
  tlsName: string
  httpsHost: string
  transports: readonly DnsClientTransport[]
}

const PLAIN_DOT_DOH: readonly DnsClientTransport[] = ["udp", "tcp", "tls", "https"]

const SERVICES: Readonly<Record<Exclude<Provider, "local">, readonly Service[]>> = {
  cloudflare: [
    {
      does: "open",
      addresses: ["1.1.1.1", "2606:4700:4700::1111"],
      tlsName: "one.one.one.one",
      httpsHost: "cloudflare-dns.com",
      transports: [...PLAIN_DOT_DOH, "h3"],
    },
    {
      does: "malware",
      addresses: ["1.1.1.2", "2606:4700:4700::1112"],
      tlsName: "security.cloudflare-dns.com",
      httpsHost: "security.cloudflare-dns.com",
      transports: PLAIN_DOT_DOH,
    },
    {
      does: "family",
      addresses: ["1.1.1.3", "2606:4700:4700::1113"],
      tlsName: "family.cloudflare-dns.com",
      httpsHost: "family.cloudflare-dns.com",
      transports: PLAIN_DOT_DOH,
    },
  ],
  quad9: [
    {
      does: "secure",
      addresses: ["9.9.9.9", "2620:fe::fe"],
      tlsName: "dns.quad9.net",
      httpsHost: "dns.quad9.net",
      transports: PLAIN_DOT_DOH,
    },
    {
      does: "noBlocking",
      addresses: ["9.9.9.10", "2620:fe::10"],
      tlsName: "dns10.quad9.net",
      httpsHost: "dns10.quad9.net",
      transports: PLAIN_DOT_DOH,
    },
    {
      does: "secureSubnet",
      addresses: ["9.9.9.11", "2620:fe::11"],
      tlsName: "dns11.quad9.net",
      httpsHost: "dns11.quad9.net",
      transports: PLAIN_DOT_DOH,
    },
  ],
  google: [
    {
      does: "openSubnet",
      addresses: ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
      tlsName: "dns.google",
      httpsHost: "dns.google",
      transports: PLAIN_DOT_DOH,
    },
  ],
}

// The entries of a service: each address, then each transport of the address.
function entriesOf(service: Service): KnownServer[] {
  return service.addresses.flatMap((address) =>
    service.transports.map((transport) => {
      const port = DEFAULT_PORTS[transport]
      const name = transport === "https" || transport === "h3" ? service.httpsHost : service.tlsName
      const path = transport === "https" || transport === "h3" ? DOH_PATH : ""
      return { server: serverText(transport, address, port, name, path), transport, port, does: service.does }
    }),
  )
}

// The public entries, by provider, in the order of the list.
export const PUBLIC_SERVERS: readonly ServerGroup[] = (["cloudflare", "quad9", "google"] as const).map((provider) => ({
  provider,
  items: SERVICES[provider].flatMap(entriesOf),
}))

// The settings of the node that give the group "This server".
export type NodeListeners = Pick<
  NodeSettings,
  | "listen"
  | "tls_listen"
  | "https_listen"
  | "http3_listen"
  | "quic_listen"
  | "tls_server_name"
  | "acme_names"
  | "http_path"
>

// The port of each list of listeners where an entry leaves it out (manual/server/configuration.md of the
// server).
const LIST_PORTS = { listen: 5300, tls_listen: 853, https_listen: 443, http3_listen: 443, quic_listen: 853 } as const

type Listener = { address: string; port: number }

const FOUR = /^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?$/
const SIX_WITH_PORT = /^\[([0-9A-Fa-f:.]+)\](?::(\d+))?$/
const SIX = /^[0-9A-Fa-f:.]+$/

// Whether an address is link-local, 169.254.0.0/16 or fe80::/10. The rule of the target of the
// server refuses such an address in every case, also for a listener of this server.
export function isLinkLocal(address: string): boolean {
  if (!isSix(address)) return address.startsWith("169.254.")
  const first = address.split(":")[0] ?? ""
  if (first === "") return false
  return (Number.parseInt(first, 16) & 0xffc0) === 0xfe80
}

// The address and the port that a query of the DNS client reaches a listener at, as the gate of
// the server reads it (DnsListener::answers in crates/core/src/destination.rs). An entry on a
// device, such as 192.168.1.2:53@eth0, gives nothing, because the query of this server arrives on
// lo, not on that device. The device lo stays, and goes from the text. A link-local address gives
// nothing, because the rule of the target refuses it. A port 0, and an entry that does not read,
// give nothing either.
export function listenerOf(entry: string, defaultPort: number): Listener | null {
  const [head = "", device] = entry.split("@")
  if (device !== undefined && device.trim() !== "lo") return null
  const text = head.trim()
  const match = FOUR.exec(text) ?? SIX_WITH_PORT.exec(text)
  const address = match?.[1] ?? (SIX.test(text) && text.includes(":") ? text : null)
  if (address === null || isLinkLocal(address)) return null
  const port = match?.[2] === undefined ? defaultPort : Number(match[2])
  if (port < 1 || port > 65535) return null
  // The configuration refuses a wildcard in each list of DNS listeners (manual/server/configuration.md of
  // the server). The guard stays for an answer of an older server: the gate reads a wildcard as
  // the loopback address of its family.
  if (address === "0.0.0.0") return { address: "127.0.0.1", port }
  if (isSix(address) && /^[0:]+$/.test(address)) return { address: "::1", port }
  return { address, port }
}

// The name on the certificate of the encrypted listeners: tls_server_name, or the first name of
// acme_names that is not a wildcard, or null.
function certificateName(node: NodeListeners): string | null {
  const named = node.tls_server_name?.trim()
  if (named) return named
  return node.acme_names?.find((name) => !name.startsWith("*")) ?? null
}

export type LocalServers = {
  servers: KnownServer[]
  // The node has encrypted listeners, and no name for their certificate, so they give no entry.
  unnamed: boolean
}

// The entries of the group "This server", from the settings of the node. Each entry of listen
// gives UDP and TCP. Each encrypted listener gives one entry of its transport, where the node
// names its certificate. http_listen gives none, because it serves plain HTTP to a proxy.
export function localServers(node: NodeListeners): LocalServers {
  const name = certificateName(node)
  const path = node.http_path ?? DOH_PATH
  const lists: [keyof typeof LIST_PORTS, readonly DnsClientTransport[]][] = [
    ["listen", ["udp", "tcp"]],
    ["tls_listen", ["tls"]],
    ["https_listen", ["https"]],
    ["http3_listen", ["h3"]],
    ["quic_listen", ["quic"]],
  ]
  const servers: KnownServer[] = []
  let unnamed = false
  for (const [list, transports] of lists) {
    for (const entry of node[list] ?? []) {
      const listener = listenerOf(entry, LIST_PORTS[list])
      if (listener === null) continue
      for (const transport of transports) {
        const encrypted = transport !== "udp" && transport !== "tcp"
        if (encrypted && name === null) {
          unnamed = true
          continue
        }
        const server = serverText(transport, listener.address, listener.port, name ?? "", path)
        if (servers.some((known) => known.server === server)) continue
        servers.push({ server, transport, port: listener.port, does: "local" })
      }
    }
  }
  return { servers, unnamed }
}

// The groups of the list: the public ones, then "This server" where the node has entries.
export function serverGroups(local: LocalServers | null): ServerGroup[] {
  const groups: ServerGroup[] = [...PUBLIC_SERVERS]
  if (local !== null && local.servers.length > 0) groups.push({ provider: "local", items: local.servers })
  return groups
}

// The entries to show for the text of the field. An empty text gives the whole list, and so does
// the text of an entry, so a user who picked one can pick another. Every other text gives each
// entry whose text or words hold it, without case. wordsOf gives the words of an entry on the
// screen: its provider, its transport and what it does. A group with no match goes.
export function serverMatches(
  groups: readonly ServerGroup[],
  typed: string,
  wordsOf: (server: KnownServer, provider: Provider) => string,
): ServerGroup[] {
  const text = typed.trim().toLowerCase()
  const picked = groups.some((group) => group.items.some((known) => known.server.toLowerCase() === text))
  if (text === "" || picked) return [...groups]
  return groups
    .map((group) => ({
      provider: group.provider,
      items: group.items.filter(
        (known) =>
          known.server.toLowerCase().includes(text) || wordsOf(known, group.provider).toLowerCase().includes(text),
      ),
    }))
    .filter((group) => group.items.length > 0)
}

// What a change of the text of the field does, by the reason that the Autocomplete of Base UI
// gives. Escape on a closed list asks Base UI to empty the text ("escape-key"), and the field
// keeps it, so a second Escape loses nothing that the user typed. A pick of an entry
// ("item-press") puts the text of the entry, and every other reason is the text as typed.
export type TextChange = "keep" | "pick" | "type"

export function textChangeOf(reason: string): TextChange {
  if (reason === "escape-key") return "keep"
  if (reason === "item-press") return "pick"
  return "type"
}
