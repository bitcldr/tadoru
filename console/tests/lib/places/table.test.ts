import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { ACCOUNT_TABS, ACCOUNTS_TABS } from "../../../features/accounts/tabs.ts"
import { RULE_TABS } from "../../../features/rules/view.ts"
import { FIELDS, SECRETS, type SettingsFile, TABS } from "../../../lib/drafts/fields.ts"
import { tabOf } from "../../../lib/drafts/tabs.ts"
import { ACCOUNTS_PATH, SERVER_LOG_PATH, SHARED_KEYS_PATH, visibleNavigation } from "../../../lib/navigation.ts"
import { searchPlaces } from "../../../lib/places/match.ts"
import {
  COPIED_TABS,
  placeEntries,
  placesFor,
  seesZones,
  settingAddress,
  zoneAddress,
  zonePlaces,
} from "../../../lib/places/table.ts"
import type { Role } from "../../../lib/session/store.ts"
import { ROOT, sessionOf } from "../../helpers.ts"

// common.json, read once, because text() reads the file at each call.
const MESSAGES: unknown = JSON.parse(readFileSync(join(ROOT, "i18n/locales/en/common.json"), "utf8"))
const text = (key: string) =>
  key.split(".").reduce<unknown>((node, part) => (node as Record<string, unknown> | undefined)?.[part], MESSAGES)

const ROLES: Role[] = ["admin", "operator", "viewer"]
const t = (key: string) => {
  const found = text(key)
  return typeof found === "string" ? found : key
}

test("each setting of the table has one place, on the page and the tab that show it", () => {
  const settings = placeEntries().filter((entry) => entry.kind === "setting")
  assert.equal(settings.length, FIELDS.length + SECRETS.length)
  for (const field of FIELDS) {
    const found = settings.filter((entry) => entry.key === field.key && entry.id.startsWith(`setting:${field.file}:`))
    assert.equal(found.length, 1, field.key)
    const [entry] = found
    const tab = tabOf(field.file, field.key)
    assert.ok(tab !== null, field.key)
    const label = TABS[field.file].find((each) => each.id === tab)?.label
    // The page of a file with one tab shows no list of tabs.
    assert.equal(entry?.trail[1], TABS[field.file].length > 1 ? label : undefined, field.key)
    assert.equal(entry?.label, `settingsFields.${field.file}.${field.key}.label`)
    assert.deepEqual(entry?.help, [
      `settingsFields.${field.file}.${field.key}.short`,
      `settingsFields.${field.file}.${field.key}.help`,
    ])
  }
})

test("each key of a label, a trail and a help has a text", () => {
  for (const entry of placeEntries()) {
    for (const key of [entry.label, ...entry.trail, ...(entry.help ?? [])]) {
      assert.equal(typeof text(key), "string", `${entry.id}: ${key}`)
    }
  }
})

test("each id is unique", () => {
  const ids = placeEntries().map((entry) => entry.id)
  assert.equal(new Set(ids).size, ids.length)
})

test("the pages are the pages of the sidebar of the role, and Your account", () => {
  for (const role of ROLES) {
    const pages = placesFor(sessionOf(role), t).filter((place) => place.kind === "page")
    const sidebar = visibleNavigation(sessionOf(role)).flatMap((group) => group.items.map((item) => item.path))
    assert.deepEqual(
      pages.map((place) => place.href),
      [...sidebar, "/account/"],
      role,
    )
  }
})

test("an operator and a viewer get no place of Accounts, and an admin gets it", () => {
  assert.ok(placesFor(sessionOf("admin"), t).some((place) => place.page === ACCOUNTS_PATH))
  for (const role of ["operator", "viewer"] as const) {
    assert.ok(!placesFor(sessionOf(role), t).some((place) => place.page === ACCOUNTS_PATH), role)
  }
})

// A line of the server log can name an account.
test("a viewer gets no place of the Server log, and an operator and an admin get it", () => {
  const logs = (role: "admin" | "operator" | "viewer") =>
    placesFor(sessionOf(role), t).filter((place) => place.page === SERVER_LOG_PATH)
  assert.deepEqual(
    logs("viewer").map((place) => place.href),
    [],
  )
  for (const role of ["operator", "admin"] as const) {
    assert.deepEqual(
      logs(role).map((place) => [place.kind, place.href]),
      [["page", "/logs/"]],
      role,
    )
  }
})

// The name of a key says who can change a zone, so a viewer gets no place of the page.
test("the search box finds Shared keys by its name for an operator and an admin, and not for a viewer", () => {
  const found = (role: Role) =>
    searchPlaces(placesFor(sessionOf(role), t), "shared keys").flatMap((group) =>
      group.items.map((place) => place.href),
    )
  for (const role of ["operator", "admin"] as const) assert.equal(found(role)[0], SHARED_KEYS_PATH, role)
  assert.ok(!found("viewer").includes(SHARED_KEYS_PATH))
})

test("a viewer gets each setting but those of the sign-in, which an admin alone reads", () => {
  const settings = (role: Role) =>
    placesFor(sessionOf(role), t)
      .filter((place) => place.kind === "setting")
      .map((place) => place.id)
  const ofSignIn = (id: string) => id.startsWith("setting:signIn:")
  assert.equal(settings("admin").length, FIELDS.length + SECRETS.length)
  assert.equal(settings("admin").filter(ofSignIn).length, 10)
  for (const role of ["viewer", "operator"] as const) {
    assert.deepEqual(
      settings(role),
      settings("admin").filter((id) => !ofSignIn(id)),
      role,
    )
  }
})

test("the Sign-in page has one place of its own, no place for a tab, and its settings open with no tab", () => {
  const entries = placeEntries().filter((entry) => entry.page === "/settings/sign-in/")
  assert.deepEqual(
    entries.filter((entry) => entry.kind !== "setting").map((entry) => [entry.kind, entry.href]),
    [["page", "/settings/sign-in/"]],
  )
  assert.equal(settingAddress("signIn", "oidc.issuer"), "/settings/sign-in/?setting=oidc.issuer")
})

test("the copies of the tabs of Rules, Your account and Accounts are the tabs of those features", () => {
  const copy = (page: string) => COPIED_TABS.find((entry) => entry.page === page)?.tabs
  assert.deepEqual(copy("/rules/"), RULE_TABS)
  assert.deepEqual(copy("/account/"), ACCOUNT_TABS)
  assert.deepEqual(copy("/settings/accounts/"), ACCOUNTS_TABS)
})

test("the address of a setting opens its page and its tab, and names the setting", () => {
  const href = (id: string) => placeEntries().find((entry) => entry.id === id)?.href
  assert.equal(href("setting:server:zones.ns_ttl"), "/settings/dns/?tab=zones&setting=zones.ns_ttl")
  assert.equal(href("setting:node:quic_listen"), "/settings/node/?tab=encryption&setting=quic_listen")
  assert.equal(href("setting:blocking:min_rules"), "/settings/blocking/?tab=lists&setting=min_rules")
  // The first tab is the one that the page opens, so the address leaves it out.
  assert.equal(href("setting:server:resolution"), "/settings/dns/?setting=resolution")
  assert.equal(href("setting:server:zones.transfer.allow"), "/settings/dns/?tab=zones&setting=zones.transfer.allow")
})

test("settingAddress gives the address of the search box for a field and for a secret, and null for no field", () => {
  assert.equal(
    settingAddress("server", "zones.transfer.allow"),
    "/settings/dns/?tab=zones&setting=zones.transfer.allow",
  )
  assert.equal(settingAddress("server", "resolution"), "/settings/dns/?setting=resolution")
  assert.equal(
    settingAddress("node", "tls_pkcs12_password"),
    "/settings/node/?tab=encryption&setting=tls_pkcs12_password",
  )
  assert.equal(settingAddress("server", "zones.transfer.allow[0].key"), null)
  assert.equal(settingAddress("server", "tls_pkcs12_password"), null)
  assert.equal(settingAddress("blocking", "nosuch"), null)
  // Each setting place opens the same address, so a link and the search box go to one place.
  for (const entry of placeEntries().filter((each) => each.kind === "setting")) {
    const [, file = "", key = ""] = /^setting:([^:]+):(.+)$/.exec(entry.id) ?? []
    assert.equal(settingAddress(file as SettingsFile, key), entry.href, entry.id)
  }
})

test("zoneAddress percent-encodes the id as one part of the path, and names a panel with ?panel=", () => {
  assert.equal(zoneAddress("home-arpa"), "/zones/home-arpa/")
  assert.equal(zoneAddress("a b/%"), "/zones/a%20b%2F%25/")
  assert.equal(zoneAddress("home-arpa", "transfers"), "/zones/home-arpa/?panel=transfers")
  assert.equal(zoneAddress("a b/%", "transfers"), "/zones/a%20b%2F%25/?panel=transfers")
})

test("the address of a tab opens its page with ?tab=, and the first tab with none", () => {
  const href = (id: string) => placeEntries().find((entry) => entry.id === id)?.href
  assert.equal(href("tab:/settings/dns/:zones"), "/settings/dns/?tab=zones")
  assert.equal(href("tab:/settings/dns/:resolving"), "/settings/dns/")
  assert.equal(href("tab:/rules/:regex"), "/rules/?tab=regex")
  assert.equal(href("tab:/account/:tokens"), "/account/?tab=tokens")
  assert.equal(href("page:/zones/"), "/zones/")
})

test("the trail names the places above each place", () => {
  const trail = (id: string) => placesFor(sessionOf("admin"), t).find((place) => place.id === id)?.trail
  assert.deepEqual(trail("page:/zones/"), ["Serve"])
  assert.deepEqual(trail("page:/account/"), ["User menu"])
  assert.deepEqual(trail("tab:/settings/dns/:zones"), ["Settings", "DNS"])
  assert.deepEqual(trail("tab:/account/:tokens"), ["User menu", "Your account"])
  assert.deepEqual(trail("setting:server:zones.ns_ttl"), ["DNS", "Zones"])
  assert.deepEqual(trail("setting:node:listen"), ["This node", "Listening"])
})

test("a place takes its words from the keys of the page", () => {
  const place = placesFor(sessionOf("viewer"), t).find((each) => each.id === "setting:server:zones.ns_ttl")
  assert.equal(place?.label, text("settingsFields.server.zones.ns_ttl.label"))
  // The box matches the short text under the label and the whole help of
  // the popup.
  assert.equal(
    place?.help,
    `${text("settingsFields.server.zones.ns_ttl.short")} ${text("settingsFields.server.zones.ns_ttl.help")}`,
  )
  assert.equal(place?.key, "zones.ns_ttl")
  const page = placesFor(sessionOf("viewer"), t).find((each) => each.id === "page:/zones/")
  assert.equal(page?.label, text("nav.zones"))
  assert.equal(page?.help, "")
  assert.equal(page?.key, "")
})

const ZONES = [
  { id: "lab-test", name: "lab.test." },
  { id: "home-lan", name: "home.lan." },
]

test("each role gets the zones of the list, sorted by name, with no final dot", () => {
  for (const role of ROLES) {
    assert.ok(seesZones(sessionOf(role)), role)
    const zones = zonePlaces(ZONES, sessionOf(role), t)
    assert.deepEqual(
      zones.map((place) => [place.id, place.kind, place.label]),
      [
        ["zone:home-lan", "zone", "home.lan"],
        ["zone:lab-test", "zone", "lab.test"],
      ],
      role,
    )
  }
})

test("a zone opens the page of the zone, and its trail is the Zones page", () => {
  const [zone] = zonePlaces([{ id: "home-lan", name: "home.lan." }], sessionOf("viewer"), t)
  assert.equal(zone?.href, "/zones/home-lan/")
  assert.equal(zone?.page, "/zones/")
  assert.deepEqual(zone?.trail, ["Serve", "Zones"])
  assert.equal(zone?.help, "")
  assert.equal(zone?.key, "")
})

test("the id of a zone goes into the path as one part", () => {
  const [zone] = zonePlaces([{ id: "a/b", name: "odd." }], sessionOf("viewer"), t)
  assert.equal(zone?.href, "/zones/a%2Fb/")
})

test("the root zone shows as a dot", () => {
  const [zone] = zonePlaces([{ id: "root", name: "." }], sessionOf("viewer"), t)
  assert.equal(zone?.label, ".")
})

test("no list gives no zone", () => {
  assert.deepEqual(zonePlaces([], sessionOf("admin"), t), [])
})

// The box finds each secret as it finds a field, right after the field
// that it follows, and opens it on its tab.
test("each secret has one place right after the field that it follows, on the tab of its section", () => {
  const settings = placeEntries().filter((entry) => entry.kind === "setting")
  for (const secret of SECRETS) {
    const index = settings.findIndex((entry) => entry.id === `setting:${secret.file}:${secret.name}`)
    assert.ok(index > 0, secret.name)
    const entry = settings[index]
    assert.equal(settings[index - 1]?.key, secret.after, secret.name)
    const tab = TABS[secret.file].find((each) => each.sections.includes(secret.section))
    assert.equal(entry?.trail[1], tab?.label, secret.name)
    assert.equal(entry?.label, `settingsFields.${secret.file}.${secret.name}.label`)
    // The first tab opens with no ?tab=, so its address leaves the tab out.
    const first = TABS[secret.file][0] === tab
    const query = first ? `setting=${secret.name}` : `tab=${tab?.id}&setting=${secret.name}`
    assert.equal(entry?.href, `/settings/node/?${query}`)
  }
})
