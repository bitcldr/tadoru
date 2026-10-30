import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import {
  canOpen,
  findPage,
  isCurrentItem,
  isCurrentPage,
  navigation,
  type NavigationGroup,
  visibleNavigation,
} from "../../lib/navigation.ts"
import type { Role } from "../../lib/session/store.ts"

const ROLES: Role[] = ["admin", "operator", "viewer"]

type Row = { group: string; page: string; path: string }

// Reads the table under "## The sidebar" of the page map, which is the
// source of truth for the sidebar.
function pageMapRows(): Row[] {
  const text = readFileSync(new URL("../../docs/00-project/05-page-map.md", import.meta.url), "utf8")
  const section = text.split("## The sidebar")[1]?.split("\n## ")[0] ?? ""
  return section
    .split("\n")
    .filter((line) => line.startsWith("|"))
    .slice(2)
    .map((line) => {
      const [group, page, path] = line
        .split("|")
        .slice(1, 4)
        .map((cell) => cell.trim().replaceAll("`", ""))
      return { group: group ?? "", page: page ?? "", path: path ?? "" }
    })
}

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

test("navigation holds the groups, pages and paths of the page map, in order", () => {
  const rows = pageMapRows()
  assert.equal(rows.length, 12)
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
    pageMapRows().map((row) => row.path),
  )
  for (const role of ROLES.filter((r) => r !== "admin")) {
    assert.ok(!paths(role).includes("/settings/accounts/"), role)
    assert.equal(paths(role).length, 11, role)
  }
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

// The paths of the pages of the dashboard in the route table of app/router.tsx, such as
// "/settings/dns/". The table names each path without its slashes, as in page("settings/dns", ...).
function dashboardPaths(): Set<string> {
  const table = readFileSync(new URL("../../app/router.tsx", import.meta.url), "utf8")
  const dashboard = table.slice(table.indexOf("dashboard.addChildren("))
  const names = [...dashboard.matchAll(/(?:page\(\s*|path: )"([^"]*)"/g)].map(([, name = ""]) =>
    name.replace(/^\/|\/$/g, ""),
  )
  return new Set(names.map((name) => (name === "" ? "/" : `/${name}/`)))
}

test("every path of navigation has a route in the dashboard", () => {
  const paths = dashboardPaths()
  assert.ok(paths.has("/settings/dns/"), "the scan found no route")
  for (const { path } of flatten(navigation)) assert.ok(paths.has(path), path)
})

test("every child path of navigation has a route in the dashboard", () => {
  const paths = dashboardPaths()
  for (const group of navigation) {
    for (const item of group.items) {
      for (const child of "children" in item ? item.children : []) assert.ok(paths.has(child), child)
    }
  }
})

test("Your account has a route in the dashboard", () => {
  assert.ok(dashboardPaths().has("/account/"))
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
  for (const path of ["/zones/", "/zones/zone/", "/zones/zone"]) {
    assert.deepEqual([findPage(path)?.group.label, findPage(path)?.item.label], ["nav.serve", "nav.zones"], path)
  }
})

test("findPage keeps the overview to the root path alone", () => {
  assert.equal(findPage("/")?.item.label, "nav.overview")
  assert.equal(findPage("/zones/other/"), null)
})

test("isCurrentItem marks the item for its own path and for a child path", () => {
  const item = { label: "nav.zones", path: "/zones/", children: ["/zones/zone/"] }
  assert.equal(isCurrentItem(item, "/zones/"), true)
  assert.equal(isCurrentItem(item, "/zones/zone"), true)
  assert.equal(isCurrentItem(item, "/zones/keys/"), false)
  assert.equal(isCurrentItem({ label: "nav.cache", path: "/cache/" }, "/zones/zone/"), false)
})

test("every child path of navigation ends in a slash and lies under its item", () => {
  for (const group of navigation) {
    for (const item of group.items) {
      for (const child of "children" in item ? item.children : []) {
        assert.ok(child.endsWith("/") && child.startsWith(item.path), child)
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
