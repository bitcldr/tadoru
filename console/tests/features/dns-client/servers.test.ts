import assert from "node:assert/strict"
import { test } from "node:test"

import {
  DEFAULT_PORTS,
  type KnownServer,
  listenerOf,
  localServers,
  type NodeListeners,
  PUBLIC_SERVERS,
  serverGroups,
  serverMatches,
  serverText,
  textChangeOf,
} from "../../../features/dns-client/servers.ts"

const all = (groups = PUBLIC_SERVERS): KnownServer[] => groups.flatMap((group) => group.items)

// The words of an entry as the page shows them, for the filter.
const WORDS = { cloudflare: "Cloudflare", quad9: "Quad9", google: "Google", local: "This server" }
const TRANSPORT_WORDS = { udp: "UDP", tcp: "TCP", tls: "DoT", https: "DoH", h3: "DoH3", quic: "DoQ" }
const wordsOf = (server: KnownServer, provider: keyof typeof WORDS) =>
  `${WORDS[provider]} ${TRANSPORT_WORDS[server.transport]} ${server.does}`

// A copy of the table of the public services, "The known servers", of the design page "The Tools"
// of the console. The design leaves this repository (decision 918), so the test reads no page of
// it. A change of the table changes the design page, this copy and PUBLIC_SERVERS together. Each
// row gives the provider, the addresses, the name of DoT, the URL of DoH and the transports.
const SOURCE_ROWS: readonly {
  provider: string
  addresses: readonly string[]
  tlsName: string
  url: string
  transports: readonly string[]
}[] = [
  {
    provider: "Cloudflare",
    addresses: ["1.1.1.1", "2606:4700:4700::1111"],
    tlsName: "one.one.one.one",
    url: "https://cloudflare-dns.com/dns-query",
    transports: ["UDP", "TCP", "DoT", "DoH", "DoH3"],
  },
  {
    provider: "Cloudflare",
    addresses: ["1.1.1.2", "2606:4700:4700::1112"],
    tlsName: "security.cloudflare-dns.com",
    url: "https://security.cloudflare-dns.com/dns-query",
    transports: ["UDP", "TCP", "DoT", "DoH"],
  },
  {
    provider: "Cloudflare",
    addresses: ["1.1.1.3", "2606:4700:4700::1113"],
    tlsName: "family.cloudflare-dns.com",
    url: "https://family.cloudflare-dns.com/dns-query",
    transports: ["UDP", "TCP", "DoT", "DoH"],
  },
  {
    provider: "Quad9",
    addresses: ["9.9.9.9", "2620:fe::fe"],
    tlsName: "dns.quad9.net",
    url: "https://dns.quad9.net/dns-query",
    transports: ["UDP", "TCP", "DoT", "DoH"],
  },
  {
    provider: "Quad9",
    addresses: ["9.9.9.10", "2620:fe::10"],
    tlsName: "dns10.quad9.net",
    url: "https://dns10.quad9.net/dns-query",
    transports: ["UDP", "TCP", "DoT", "DoH"],
  },
  {
    provider: "Quad9",
    addresses: ["9.9.9.11", "2620:fe::11"],
    tlsName: "dns11.quad9.net",
    url: "https://dns11.quad9.net/dns-query",
    transports: ["UDP", "TCP", "DoT", "DoH"],
  },
  {
    provider: "Google",
    addresses: ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
    tlsName: "dns.google",
    url: "https://dns.google/dns-query",
    transports: ["UDP", "TCP", "DoT", "DoH"],
  },
]

const SCHEMES = { UDP: "udp", TCP: "tcp", DoT: "tls", DoH: "https", DoH3: "h3", DoQ: "quic" } as const

test("the public entries are those of the table of sources, and no others", () => {
  const rows = SOURCE_ROWS
  assert.equal(rows.length, 7, "the table of the known servers has 7 services")
  const expected = rows.flatMap((row) =>
    row.addresses.flatMap((address) =>
      row.transports.map((word) => {
        const transport = SCHEMES[word as keyof typeof SCHEMES]
        assert.ok(transport !== undefined, `${row.provider}: ${word} is no transport`)
        // The URL of the row gives the host and the path of DoH and DoH3 (C77-A-208).
        const url = new URL(row.url)
        if (transport === "udp") return address
        if (transport === "tcp") return `tcp://${address}`
        if (transport === "tls" || transport === "quic") return `${transport}://${row.tlsName} (${address})`
        return `${transport}://${url.host}${url.pathname} (${address})`
      }),
    ),
  )
  assert.deepEqual(
    all()
      .map((known) => known.server)
      .sort(),
    expected.sort(),
  )
  // The groups follow the providers of the table, in its order.
  const providers = [...new Set(rows.map((row) => row.provider.toLowerCase()))]
  assert.deepEqual(
    PUBLIC_SERVERS.map((group) => group.provider),
    providers,
  )
})

test("each public entry has the form of its transport, the address of its entry and the default port", () => {
  for (const known of all()) {
    assert.equal(known.port, DEFAULT_PORTS[known.transport], known.server)
    switch (known.transport) {
      case "udp":
        assert.match(known.server, /^[0-9a-f.:]+$/, known.server)
        break
      case "tcp":
        assert.match(known.server, /^tcp:\/\/[0-9a-f.:]+$/, known.server)
        break
      case "tls":
      case "quic":
        assert.match(known.server, new RegExp(`^${known.transport}://[a-z0-9.-]+ \\([0-9a-f.:]+\\)$`), known.server)
        break
      case "https":
      case "h3":
        assert.match(
          known.server,
          new RegExp(`^${known.transport}://[a-z0-9.-]+/dns-query \\([0-9a-f.:]+\\)$`),
          known.server,
        )
        break
    }
  }
})

test("no text stands twice, and no provider offers DoQ or DoH3 that its page does not state", () => {
  const texts = all().map((known) => known.server)
  assert.equal(new Set(texts).size, texts.length)
  assert.equal(all().filter((known) => known.transport === "quic").length, 0)
  const h3 = all().filter((known) => known.transport === "h3")
  assert.deepEqual(
    h3.map((known) => known.server),
    ["h3://cloudflare-dns.com/dns-query (1.1.1.1)", "h3://cloudflare-dns.com/dns-query (2606:4700:4700::1111)"],
  )
})

test("the text of an entry names a port only where it is not the default of its transport", () => {
  assert.equal(serverText("udp", "192.0.2.1", 53), "192.0.2.1")
  assert.equal(serverText("udp", "192.0.2.1", 5300), "192.0.2.1:5300")
  assert.equal(serverText("udp", "2001:db8::1", 53), "2001:db8::1")
  assert.equal(serverText("udp", "2001:db8::1", 5300), "[2001:db8::1]:5300")
  assert.equal(serverText("tcp", "::1", 5300), "tcp://[::1]:5300")
  assert.equal(serverText("tls", "::1", 853, "dns.example"), "tls://dns.example (::1)")
  assert.equal(serverText("quic", "192.0.2.1", 8853, "dns.example"), "quic://dns.example:8853 (192.0.2.1)")
  assert.equal(serverText("https", "192.0.2.1", 8443, "dns.example", "/q"), "https://dns.example:8443/q (192.0.2.1)")
  assert.equal(
    serverText("h3", "192.0.2.1", 443, "dns.example", "/dns-query"),
    "h3://dns.example/dns-query (192.0.2.1)",
  )
})

test("a listener reads as the gate of the server reads it", () => {
  // A query of this server reaches a listener on a device on lo, not on the device, so such an
  // entry gives nothing. The device lo is the one that the query arrives on (C77-A-202).
  assert.equal(listenerOf("192.168.1.2:53@eth0", 5300), null)
  assert.equal(listenerOf("[2001:db8::5]:53@vrf-blue", 5300), null)
  assert.deepEqual(listenerOf("127.0.0.1:53@lo", 5300), { address: "127.0.0.1", port: 53 })
  // The rule of the target refuses a link-local address in every case (C77-A-203).
  assert.equal(listenerOf("169.254.1.1:53", 5300), null)
  assert.equal(listenerOf("[fe80::1]:53", 5300), null)
  assert.equal(listenerOf("febf::1", 5300), null)
  assert.deepEqual(listenerOf("[fec0::1]:53", 5300), { address: "fec0::1", port: 53 })
  assert.deepEqual(listenerOf("169.255.0.1", 5300), { address: "169.255.0.1", port: 5300 })
  assert.deepEqual(listenerOf("127.0.0.1", 5300), { address: "127.0.0.1", port: 5300 })
  assert.deepEqual(listenerOf("[::1]:5353", 5300), { address: "::1", port: 5353 })
  assert.deepEqual(listenerOf("[2001:db8::5]", 853), { address: "2001:db8::5", port: 853 })
  assert.deepEqual(listenerOf("2001:db8::5", 853), { address: "2001:db8::5", port: 853 })
  // The configuration refuses a wildcard. An older server can still give one, and the gate reads
  // it as the loopback address of its family, as DnsListener::answers does.
  assert.deepEqual(listenerOf("0.0.0.0:853", 853), { address: "127.0.0.1", port: 853 })
  assert.deepEqual(listenerOf("[::]:443", 443), { address: "::1", port: 443 })
  assert.equal(listenerOf("127.0.0.1:0", 5300), null)
  assert.equal(listenerOf("127.0.0.1:70000", 5300), null)
  assert.equal(listenerOf("dns.example:53", 5300), null)
  assert.equal(listenerOf("", 5300), null)
})

const NODE: NodeListeners = {
  listen: ["127.0.0.1:5377", "[::1]:5377", "192.168.1.2@eth0", "192.168.1.3@lo", "169.254.1.1", "[fe80::1]:53"],
  tls_listen: ["127.0.0.1:8857"],
  https_listen: ["0.0.0.0"],
  http3_listen: ["127.0.0.1:8447"],
  quic_listen: ["[::]:853"],
  tls_server_name: "dns.lab.test",
  acme_names: [],
  http_path: "/q",
}

test("each listener of the node gives its entries, with the name of its certificate and its path", () => {
  const local = localServers(NODE)
  assert.equal(local.unnamed, false)
  assert.deepEqual(
    local.servers.map((known) => [known.server, known.transport, known.port, known.does]),
    [
      ["127.0.0.1:5377", "udp", 5377, "local"],
      ["tcp://127.0.0.1:5377", "tcp", 5377, "local"],
      ["[::1]:5377", "udp", 5377, "local"],
      ["tcp://[::1]:5377", "tcp", 5377, "local"],
      ["192.168.1.3:5300", "udp", 5300, "local"],
      ["tcp://192.168.1.3:5300", "tcp", 5300, "local"],
      ["tls://dns.lab.test:8857 (127.0.0.1)", "tls", 8857, "local"],
      ["https://dns.lab.test/q (127.0.0.1)", "https", 443, "local"],
      ["h3://dns.lab.test:8447/q (127.0.0.1)", "h3", 8447, "local"],
      ["quic://dns.lab.test (::1)", "quic", 853, "local"],
    ],
  )
})

test("the name of the certificate comes from tls_server_name, then from acme_names past a wildcard", () => {
  const acme = localServers({ ...NODE, tls_server_name: null, acme_names: ["*.lab.test", "dns.acme.test"] })
  assert.ok(acme.servers.some((known) => known.server === "tls://dns.acme.test:8857 (127.0.0.1)"))
  const none = localServers({ ...NODE, tls_server_name: "", acme_names: ["*.lab.test"] })
  assert.equal(none.unnamed, true)
  assert.deepEqual(
    none.servers.map((known) => known.transport),
    ["udp", "tcp", "udp", "tcp", "udp", "tcp"],
  )
  // Without an encrypted listener, no name is needed.
  assert.equal(localServers({ listen: ["127.0.0.1:53"], tls_server_name: null }).unnamed, false)
})

test("a node with no listener in the lists gives no group, and the path of DoH defaults to /dns-query", () => {
  assert.deepEqual(serverGroups(localServers({ listen: [] })), [...PUBLIC_SERVERS])
  assert.deepEqual(serverGroups(null), [...PUBLIC_SERVERS])
  const groups = serverGroups(localServers({ https_listen: ["127.0.0.1"], tls_server_name: "dns.lab.test" }))
  assert.equal(groups.at(-1)?.provider, "local")
  assert.deepEqual(
    groups.at(-1)?.items.map((known) => known.server),
    ["https://dns.lab.test/dns-query (127.0.0.1)"],
  )
})

test("an empty text and the text of an entry give the whole list", () => {
  assert.deepEqual(serverMatches(PUBLIC_SERVERS, "", wordsOf), [...PUBLIC_SERVERS])
  assert.deepEqual(serverMatches(PUBLIC_SERVERS, "  ", wordsOf), [...PUBLIC_SERVERS])
  assert.deepEqual(serverMatches(PUBLIC_SERVERS, "tls://dns.quad9.net (9.9.9.9)", wordsOf), [...PUBLIC_SERVERS])
  assert.deepEqual(serverMatches(PUBLIC_SERVERS, "TLS://DNS.QUAD9.NET (9.9.9.9) ", wordsOf), [...PUBLIC_SERVERS])
})

test("another text gives the entries whose text or words hold it, and drops a group with none", () => {
  const texts = (typed: string) => all(serverMatches(PUBLIC_SERVERS, typed, wordsOf)).map((known) => known.server)
  assert.deepEqual(texts("dns10"), [
    "tls://dns10.quad9.net (9.9.9.10)",
    "https://dns10.quad9.net/dns-query (9.9.9.10)",
    "tls://dns10.quad9.net (2620:fe::10)",
    "https://dns10.quad9.net/dns-query (2620:fe::10)",
  ])
  assert.deepEqual(
    serverMatches(PUBLIC_SERVERS, "QUAD9", wordsOf).map((group) => group.provider),
    ["quad9"],
  )
  assert.ok(texts("doh3").every((server) => server.startsWith("h3://")))
  assert.equal(texts("doh3").length, 2)
  assert.deepEqual(texts("8.8.4"), [
    "8.8.4.4",
    "tcp://8.8.4.4",
    "tls://dns.google (8.8.4.4)",
    "https://dns.google/dns-query (8.8.4.4)",
  ])
  assert.deepEqual(serverMatches(PUBLIC_SERVERS, "192.0.2.53", wordsOf), [])
})

test("the group This server matches its words too", () => {
  const groups = serverGroups(localServers(NODE))
  assert.deepEqual(
    serverMatches(groups, "this server", wordsOf).map((group) => group.provider),
    ["local"],
  )
})

// C77-A-201: Escape on a closed list makes Base UI empty the text with the reason "escape-key".
// The field keeps its text, so a second Escape loses nothing.
test("Escape keeps the text, a pick puts the entry, and every other reason is typing", () => {
  assert.equal(textChangeOf("escape-key"), "keep")
  assert.equal(textChangeOf("item-press"), "pick")
  for (const reason of ["input-change", "input-clear", "clear-press", "list-navigation", "none"]) {
    assert.equal(textChangeOf(reason), "type", reason)
  }
})
