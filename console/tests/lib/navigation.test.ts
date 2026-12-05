import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import {
  canOpen,
  DNS_CLIENT_PATH,
  findPage,
  isCurrentItem,
  isCurrentPage,
  matchesPattern,
  navigation,
  type NavigationGroup,
  oldZoneAddress,
  searchHref,
  SHARED_KEYS_PATH,
  zoneRedirect,
  topCrumbs,
  visibleNavigation,
} from "../../lib/navigation.ts"
import type { Role } from "../../lib/session/store.ts"

const ROLES: Role[] = ["admin", "operator", "viewer"]

type Row = { group: string; page: string; path: string }

// The table of the sidebar: its groups, its pages and their paths, in order. It is the source of
// truth for the sidebar, and a change of the sidebar changes this table and lib/navigation.ts
// together.
const SIDEBAR_ROWS: readonly Row[] = [
  { group: "Monitor", page: "Overview", path: "/" },
  { group: "Monitor", page: "Query log", path: "/queries/" },
  { group: "Monitor", page: "Cache", path: "/cache/" },
  { group: "Monitor", page: "Server log", path: "/logs/" },
  { group: "Filter", page: "Blocklists", path: "/blocklists/" },
  { group: "Filter", page: "Rules", path: "/rules/" },
  { group: "Filter", page: "Devices", path: "/devices/" },
  { group: "Serve", page: "Zones", path: "/zones/" },
  { group: "Serve", page: "Shared keys", path: "/settings/keys/" },
  { group: "Tools", page: "Search lists", path: "/tools/search-lists/" },
  { group: "Tools", page: "DNS client", path: "/tools/dns-client/" },
  { group: "Settings", page: "DNS", path: "/settings/dns/" },
  { group: "Settings", page: "This node", path: "/settings/node/" },
  { group: "Settings", page: "Blocking", path: "/settings/blocking/" },
  { group: "Settings", page: "Accounts", path: "/settings/accounts/" },
  { group: "Settings", page: "History", path: "/settings/history/" },
]

function messages(): Record<string, Record<string, string>> {
  return JSON.parse(readFileSync(new URL("../../i18n/locales/en/common.json", import.meta.url), "utf8"))
}

// Gives the English text of a key such as "nav.overview".
function english(key: string): string | undefined {
  const [section = "", name = ""] = key.split(".")
  return messages()[section]?.[name]
}

function flatten(groups: readonly NavigationGroup[]): Row[] {
  return groups.flatMap((group) =>
    group.items.map((item) => ({
      group: english(group.label) ?? group.label,
      page: english(item.label) ?? item.label,
      path: item.path,
    })),
  )
}

test("navigation holds the groups, pages and paths of the table of the sidebar, in order", () => {
  const rows = SIDEBAR_ROWS
  assert.equal(rows.length, 16)
  assert.deepEqual(flatten(navigation), rows)
})

test("every label of navigation is an i18next key with English text", () => {
  for (const group of navigation) {
    assert.ok(english(group.label), group.label)
    for (const item of group.items) assert.ok(english(item.label), item.label)
  }
})

test("every path of navigation starts and ends in a slash", () => {
  for (const { path } of flatten(navigation)) {
    assert.ok(path.startsWith("/"), path)
    assert.ok(path.endsWith("/"), path)
  }
})

test("visibleNavigation shows Accounts to an administrator only", () => {
  const paths = (role: Role) => flatten(visibleNavigation(role)).map((row) => row.path)
  assert.ok(paths("admin").includes("/settings/accounts/"))
  assert.deepEqual(
    paths("admin"),
    SIDEBAR_ROWS.map((row) => row.path),
  )
  for (const role of ROLES.filter((r) => r !== "admin")) {
    assert.ok(!paths(role).includes("/settings/accounts/"), role)
  }
  assert.equal(paths("operator").length, 15)
  assert.equal(paths("viewer").length, 12)
})

// The route of the DNS client takes an operator and an administrator alone.
test("visibleNavigation and canOpen give the DNS client to an operator and an administrator only", () => {
  const paths = (role: Role) => flatten(visibleNavigation(role)).map((row) => row.path)
  assert.equal(DNS_CLIENT_PATH, "/tools/dns-client/")
  assert.ok(paths("admin").includes(DNS_CLIENT_PATH))
  assert.ok(paths("operator").includes(DNS_CLIENT_PATH))
  assert.ok(!paths("viewer").includes(DNS_CLIENT_PATH))
  assert.equal(canOpen("viewer", DNS_CLIENT_PATH), false)
  assert.equal(canOpen("viewer", "/tools/dns-client"), false)
  assert.equal(canOpen("operator", DNS_CLIENT_PATH), true)
  assert.equal(canOpen("admin", DNS_CLIENT_PATH), true)
})

// A line of the log can name an account, the address of a device and the path of a file.
test("visibleNavigation and canOpen give the Server log to an operator and an administrator only", () => {
  const paths = (role: Role) => flatten(visibleNavigation(role)).map((row) => row.path)
  assert.ok(paths("admin").includes("/logs/"))
  assert.ok(paths("operator").includes("/logs/"))
  assert.ok(!paths("viewer").includes("/logs/"))
  assert.equal(canOpen("viewer", "/logs/"), false)
  assert.equal(canOpen("viewer", "/logs"), false)
  assert.equal(canOpen("operator", "/logs/"), true)
  assert.equal(canOpen("admin", "/logs/"), true)
})

// The read of the keys refuses a viewer, because the name of a key says who can change a zone.
test("visibleNavigation and canOpen give Shared keys to an operator and an administrator only", () => {
  const paths = (role: Role) => flatten(visibleNavigation(role)).map((row) => row.path)
  assert.equal(SHARED_KEYS_PATH, "/settings/keys/")
  assert.ok(paths("admin").includes(SHARED_KEYS_PATH))
  assert.ok(paths("operator").includes(SHARED_KEYS_PATH))
  assert.ok(!paths("viewer").includes(SHARED_KEYS_PATH))
  assert.equal(canOpen("viewer", SHARED_KEYS_PATH), false)
  assert.equal(canOpen("viewer", "/settings/keys"), false)
  assert.equal(canOpen("operator", SHARED_KEYS_PATH), true)
  assert.equal(canOpen("admin", SHARED_KEYS_PATH), true)
})

test("visibleNavigation keeps every group, and does not change navigation", () => {
  for (const role of ROLES) {
    assert.deepEqual(
      visibleNavigation(role).map((group) => group.label),
      navigation.map((group) => group.label),
    )
  }
  assert.ok(flatten(navigation).some((row) => row.path === "/settings/accounts/"))
})

test("visibleNavigation removes a group with no item left for the role", () => {
  const groups = [
    { label: "nav.monitor", items: [{ label: "nav.overview", path: "/" }] },
    {
      label: "nav.settings",
      items: [{ label: "nav.accounts", path: "/settings/accounts/", roles: ["admin"] as const }],
    },
  ]
  assert.deepEqual(
    visibleNavigation("viewer", groups).map((group) => group.label),
    ["nav.monitor"],
  )
  assert.deepEqual(
    visibleNavigation("admin", groups).map((group) => group.label),
    ["nav.monitor", "nav.settings"],
  )
})

test("isCurrentPage marks the page of the path, with or without the last slash", () => {
  assert.equal(isCurrentPage("/queries/", "/queries/"), true)
  assert.equal(isCurrentPage("/queries/", "/queries"), true)
  assert.equal(isCurrentPage("/settings/dns/", "/settings/dns"), true)
})

test("isCurrentPage marks the overview only on the root path", () => {
  assert.equal(isCurrentPage("/", "/"), true)
  assert.equal(isCurrentPage("/", "/queries/"), false)
})

test("isCurrentPage does not mark another page or a page with the same start", () => {
  assert.equal(isCurrentPage("/settings/dns/", "/settings/node/"), false)
  assert.equal(isCurrentPage("/cache/", "/cache-old/"), false)
})

test("canOpen lets an administrator open every page", () => {
  for (const { path } of flatten(navigation)) assert.equal(canOpen("admin", path), true, path)
})

test("canOpen keeps Accounts from a user who is not an administrator", () => {
  for (const role of ROLES.filter((r) => r !== "admin")) {
    assert.equal(canOpen(role, "/settings/accounts/"), false, role)
    assert.equal(canOpen(role, "/settings/dns/"), true, role)
  }
})

test("canOpen reads a path without its last slash as the page", () => {
  for (const role of ROLES.filter((r) => r !== "admin")) {
    assert.equal(canOpen(role, "/settings/accounts"), false, role)
  }
  assert.equal(canOpen("admin", "/settings/accounts"), true)
})

test("canOpen lets every role open a path that is not in navigation", () => {
  for (const role of ROLES) assert.equal(canOpen(role, "/account/"), true, role)
})

test("findPage gives the group and item of a page, with or without the last slash", () => {
  assert.deepEqual(
    [findPage("/settings/dns")?.group.label, findPage("/settings/dns")?.item.label],
    ["nav.settings", "nav.dns"],
  )
  assert.equal(findPage("/")?.item.label, "nav.overview")
  assert.equal(findPage("/queries/")?.group.label, "nav.monitor")
})

test("findPage answers null for a path that is not in navigation", () => {
  assert.equal(findPage("/account/"), null)
  assert.equal(findPage("/nothing/"), null)
})

test("findPage gives Serve and Zones for the page of one zone", () => {
  for (const path of ["/zones/", "/zones/home-arpa/", "/zones/home-arpa", "/zones/zone/"]) {
    assert.deepEqual([findPage(path)?.group.label, findPage(path)?.item.label], ["nav.serve", "nav.zones"], path)
  }
})

test("findPage keeps the overview to the root path alone", () => {
  assert.equal(findPage("/")?.item.label, "nav.overview")
  assert.equal(findPage("/zones/a/b/"), null)
  assert.equal(findPage("/zonesx/"), null)
})

test("isCurrentItem marks the item for its own path and for a child path", () => {
  const item = { label: "nav.zones", path: "/zones/", children: ["/zones/$id/"] }
  assert.equal(isCurrentItem(item, "/zones/"), true)
  assert.equal(isCurrentItem(item, "/zones/home-arpa"), true)
  assert.equal(isCurrentItem(item, "/zones/home-arpa/records/"), false)
  assert.equal(isCurrentItem({ label: "nav.cache", path: "/cache/" }, "/zones/home-arpa/"), false)
})

test("matchesPattern matches one part of the path for each $ part", () => {
  assert.equal(matchesPattern("/zones/$id/", "/zones/home-arpa/"), true)
  assert.equal(matchesPattern("/zones/$id/", "/zones/zone"), true)
  assert.equal(matchesPattern("/zones/$id/", "/zones/"), false)
  assert.equal(matchesPattern("/zones/$id/", "/zones//"), false)
  assert.equal(matchesPattern("/zones/$id/", "/zones/a/b/"), false)
  assert.equal(matchesPattern("/cache/", "/cache/"), true)
  assert.equal(matchesPattern("/cache/", "/cache-old/"), false)
})

// The old address of a zone opens /zones/<id>/, and a zone whose id is
// "zone" still opens at /zones/zone/.
test("oldZoneAddress gives the id of an old address of a zone, and null for any other", () => {
  assert.equal(oldZoneAddress({ id: "zone" }, { id: "home-arpa" }), "home-arpa")
  assert.equal(oldZoneAddress({ id: "zone" }, { id: "zone" }), "zone")
  assert.equal(oldZoneAddress({ id: "zone" }, {}), null)
  assert.equal(oldZoneAddress({ id: "zone" }, { id: "" }), null)
  assert.equal(oldZoneAddress({ id: "home-arpa" }, { id: "other" }), null)
})

// The route of a zone sends an old address to the path of its zone, in
// place of the old entry of the history, and the new address is not
// sent on again.
test("zoneRedirect sends an old address of a zone to the path of its zone, once", () => {
  const target = zoneRedirect({ id: "zone" }, { id: "home-arpa" })
  assert.deepEqual(target, { to: "/zones/$id/", params: { id: "home-arpa" }, replace: true })
  assert.ok(target && matchesPattern(target.to, `/zones/${target.params.id}/`))
  assert.equal(zoneRedirect(target.params, {}), null)
  assert.deepEqual(zoneRedirect({ id: "zone" }, { id: "zone" }), {
    to: "/zones/$id/",
    params: { id: "zone" },
    replace: true,
  })
  assert.equal(zoneRedirect({ id: "zone" }, {}), null)
  assert.equal(zoneRedirect({ id: "home-arpa" }, { id: "other" }), null)
})

test("every child path of navigation ends in a slash and lies under its item", () => {
  for (const group of navigation) {
    for (const item of group.items) {
      for (const child of "children" in item ? item.children : []) {
        assert.ok(child.endsWith("/") && child.startsWith(item.path), child)
        assert.ok(matchesPattern(child, child.replaceAll(/\$[^/]+/g, "x")), child)
      }
    }
  }
})

test("canOpen gives a child path the roles of its item", () => {
  const groups = [
    {
      label: "nav.settings",
      items: [
        {
          label: "nav.accounts",
          path: "/settings/accounts/",
          roles: ["admin"] as const,
          children: ["/settings/accounts/one/"],
        },
      ],
    },
  ]
  assert.equal(canOpen("viewer", "/settings/accounts/one/", groups), false)
  assert.equal(canOpen("operator", "/settings/accounts/one", groups), false)
  assert.equal(canOpen("admin", "/settings/accounts/one/", groups), true)
  assert.equal(canOpen("viewer", "/elsewhere/", groups), true)
})

test("topCrumbs gives the group and the page, and the page of your account alone", () => {
  assert.deepEqual(topCrumbs("/settings/dns/", null), [
    { kind: "group", label: "nav.settings" },
    { kind: "page", label: "nav.dns" },
  ])
  assert.deepEqual(topCrumbs("/account", null), [{ kind: "page", label: "page.account" }])
  assert.deepEqual(topCrumbs("/nothing/", { path: "/nothing/", name: "example.com" }), [])
})

const SERVE = { kind: "group", label: "nav.serve" } as const
const ZONES_LINK = { kind: "parent", label: "nav.zones", path: "/zones/" } as const

test("topCrumbs links Zones and names the zone on the page of one zone", () => {
  for (const [path, given] of [
    ["/zones/home-arpa/", "/zones/home-arpa/"],
    ["/zones/home-arpa", "/zones/home-arpa/"],
    ["/zones/home-arpa/", "/zones/home-arpa"],
  ]) {
    assert.deepEqual(
      topCrumbs(path ?? "", { path: given ?? "", name: "home.arpa" }),
      [SERVE, ZONES_LINK, { kind: "name", name: "home.arpa" }],
      String(path),
    )
  }
})

test("topCrumbs keeps Zones a link while the zone has no name: loading, failed or gone", () => {
  assert.deepEqual(topCrumbs("/zones/home-arpa/", null), [SERVE, ZONES_LINK])
  assert.deepEqual(topCrumbs("/zones/home-arpa/", { path: "/zones/home-arpa/", name: "" }), [SERVE, ZONES_LINK])
})

test("topCrumbs shows a name only on the path that gave it", () => {
  assert.deepEqual(topCrumbs("/zones/b/", { path: "/zones/a/", name: "a.example" }), [SERVE, ZONES_LINK])
  assert.deepEqual(topCrumbs("/zones/", { path: "/zones/", name: "home.arpa" }), [
    SERVE,
    { kind: "page", label: "nav.zones" },
  ])
  assert.deepEqual(topCrumbs("/", { path: "/", name: "home.arpa" }), [
    { kind: "group", label: "nav.monitor" },
    { kind: "page", label: "nav.overview" },
  ])
})

test("searchHref leaves out each key with no text", () => {
  assert.deepEqual(searchHref({ name: "ads.example.com", device: "192.168.1.20", type: "" }), {
    to: "/tools/search-lists/",
    search: { name: "ads.example.com", device: "192.168.1.20" },
  })
  assert.deepEqual(searchHref({ name: "a.example", client: "default", type: "AAAA", device: undefined }), {
    to: "/tools/search-lists/",
    search: { name: "a.example", client: "default", type: "AAAA" },
  })
  assert.deepEqual(searchHref({}), { to: "/tools/search-lists/", search: {} })
})
