// The buttons of each page by the rights of the account. Each row names a button, and the section and the
// level that its route asks for in the table of the server (ROUTES of crates/api/src/guard.rs).
import assert from "node:assert/strict"

import { cleanup, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import { canOpen, navigation } from "@/lib/navigation"
import { can, type Level, LEVELS, SECTIONS, type Section } from "@/lib/session/rights"
import * as session from "@/lib/session/store"

import { english, sessionOf } from "../helpers.ts"
import { examplesFor, open } from "../open-console.tsx"

const words = (key: string) => String(english(key))

afterEach(() => {
  cleanup()
  session.clear()
  vi.unstubAllGlobals()
})

const ZONE = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "static",
  enabled: true,
  serial: 7,
  served_serial: 7,
  first_serial: 1,
  ns_ttl: { set: null, in_force: 3600 },
  default_ttl: { set: null, in_force: 3600 },
  replication: { transfer: null, notify: null, notify_key: null, primary_key: null },
}
// Two revisions, of which the server can bring back the older one.
const revision = (number: number, running: boolean) => ({
  revision: number,
  running,
  restorable: !running,
  state: "activated",
  tag: `"${number}.a"`,
  at: 1789137416 + number,
  actor: "alice",
  origin: "api",
  command: `api:${number}`,
  summary: "set max_retries to 4 in server.toml",
  changed: { files: [] },
})
const WWW = "www.home.arpa. 300 IN A 192.0.2.1"
const OWN = {
  "/api/cache": {
    name: ".",
    below: [],
    entries: [],
    below_total: 0,
    tailored: [],
    names_hidden: false,
    totals: {
      answers: { names: 1, bytes: 100, older: 0, failed: 0, stale: 0 },
      tailored: { answers: 0, bytes: 0 },
      delegations: { cuts: 0, bytes: 0 },
      spans: { zones: 0, bytes: 0, older: 0 },
    },
  },
  "/api/revisions": [revision(2, true), revision(1, false)],
  "/api/zones": [ZONE],
  "/api/zones/home": ZONE,
  "/api/zones/home/records": { zone: "home", version: "1", next: null, records: [{ record: WWW, off: false }] },
}

// admin is a button that no set of rights gives.
type Need = readonly [Section, Level] | "admin"
type Row = readonly [button: string, need: Need]

const BUTTONS: Readonly<Record<string, readonly Row[]>> = {
  "/": [[words("blocking.turnOn"), ["blocking", "modify"]]],
  "/queries/": [[words("queries.clear.menu"), ["queries", "delete"]]],
  "/cache/": [[words("cache.flushAll"), ["cache", "modify"]]],
  "/blocklists/": [
    [words("blocklists.refreshAll"), ["blocking", "modify"]],
    [words("blocklists.known.open"), ["blocking", "modify"]],
    [words("blocklists.add"), ["blocking", "modify"]],
  ],
  "/rules/": [
    [words("rules.export.open"), ["blocking", "view"]],
    [words("rules.import.open"), ["blocking", "modify"]],
    [words("rules.addBlock"), ["blocking", "modify"]],
  ],
  "/devices/": [[words("devices.addDevice"), ["clients", "modify"]]],
  "/zones/": [
    [words("zones.add"), ["zones", "modify"]],
    ["More actions for home.arpa", ["zones", "delete"]],
  ],
  "/zones/home/": [
    [words("zones.download"), ["zones", "view"]],
    [words("zones.edit.add"), ["zones", "modify"]],
    [words("zones.edit.edit"), ["zones", "modify"]],
  ],
  "/settings/dns/": [[words("settings.table.add.forward"), ["resolver", "modify"]]],
  "/settings/node/": [
    [words("settings.access.add"), ["node", "modify"]],
    [words("settings.secret.setButton"), "admin"],
  ],
  "/settings/keys/": [[words("sharedKeys.new"), "admin"]],
  "/settings/audit/?tab=revisions": [["Actions of revision", ["history", "modify"]]],
}

const allows = (account: session.Session, need: Need) =>
  need === "admin" ? session.isAdmin(account) : can(account, ...need)
const pageOf = (address: string) => (address === "/zones/home/" ? "/zones/" : (address.split("?")[0] ?? ""))
const limited = (sections: readonly (readonly [Section, string])[]) =>
  sessionOf("limited", { sections: sections.map(([section, level]) => ({ section, level })) })

// An account with the one right, and an account with every right but that one: it has the level below, where
// the section has one.
function accountsFor(need: Need): session.Session[] {
  const every = SECTIONS.map((section) => [section, String(LEVELS[section].at(-1))] as const)
  if (need === "admin") return [limited(every)]
  const [section, level] = need
  const levels: readonly Level[] = LEVELS[section]
  const below = levels[levels.indexOf(level) - 1]
  const others = every.filter(([other]) => other !== section)
  return [limited([[section, level]]), limited(below === undefined ? others : [...others, [section, below]])]
}

const shows = (name: string) => screen.queryAllByRole("button", { name: new RegExp(`^${name}`) }).length > 0

for (const [address, rows] of Object.entries(BUTTONS)) {
  test(`${address}: each button shows with its own right, and with no other`, async () => {
    const roles = ["admin", "operator", "viewer"] as const
    // An operator has each button but those of an admin, and a viewer has those of a reader.
    for (const [button, need] of rows) {
      assert.deepEqual(
        roles.map((role) => allows(sessionOf(role), need)),
        [true, need !== "admin", need !== "admin" && need[1] === "view"],
        button,
      )
    }
    const accounts = [...roles.map((role) => sessionOf(role)), ...rows.flatMap(([, need]) => accountsFor(need))]
    for (const account of accounts.filter((each) => canOpen(each, pageOf(address)))) {
      const { refused, settled } = open(address, account, { answer: examplesFor(account, OWN) })
      await screen.findByRole("heading", { level: 1 })
      await settled()
      const who = JSON.stringify(account.rights?.sections ?? account.identity.role)
      for (const [button, need] of rows) assert.equal(shows(button), allows(account, need), `${button}: ${who}`)
      assert.deepEqual(refused, [], who)
      cleanup()
    }
  }, 60_000)
}

test("each single right opens its pages with no refused read", async () => {
  const pages = [...navigation.flatMap((group) => group.items.map((item) => item.path as string)), "/zones/home/"]
  for (const section of SECTIONS) {
    for (const level of LEVELS[section]) {
      const account = limited([[section, level]])
      for (const path of pages.filter((page) => canOpen(account, pageOf(page)))) {
        const { refused, settled } = open(path, account, { answer: examplesFor(account, OWN) })
        await screen.findByRole("heading", { level: 1 })
        await settled()
        assert.deepEqual(refused, [], `${section} ${level} ${path}`)
        cleanup()
      }
    }
  }
}, 60_000)

const oneZone = (level: Level) => sessionOf("limited", { zones: [{ zone: "home.arpa.", level }] })

test("a person who can change one zone edits its records and its state, and sees its settings with no Edit", async () => {
  const user = userEvent.setup()
  const { refused, settled } = open("/zones/", oneZone("modify"), { answer: examplesFor(oneZone("modify"), OWN) })
  await user.click(await screen.findByRole("link", { name: "home.arpa" }))
  await screen.findByRole("heading", { level: 1, name: "home.arpa" })
  await settled()
  assert.equal(shows(words("zones.edit.add")), true)
  assert.equal(shows("More actions for www"), true)
  await user.click(screen.getByRole("button", { name: "More actions for home.arpa" }))
  const items = within(await screen.findByRole("menu"))
    .getAllByRole("menuitem")
    .map((item) => item.textContent)
  assert.deepEqual(items, [words("zones.freeze"), words("zones.importRecords.menu"), words("zones.replace")])
  await user.keyboard("{Escape}")
  await user.click(screen.getByRole("tab", { name: words("zones.tabs.settings") }))
  assert.equal(await screen.findByText(words("zones.transfers.title")).then(Boolean), true)
  assert.equal(screen.queryAllByText(words("feedback.closedList")).length > 0, true)
  assert.equal(shows(words("zones.edit.edit")), false)
  assert.deepEqual(refused, [])
})

test("a person who can see one zone changes nothing on it", async () => {
  const { refused, settled } = open("/zones/home/", oneZone("view"), { answer: examplesFor(oneZone("view"), OWN) })
  await screen.findByRole("heading", { level: 1, name: "home.arpa" })
  await settled()
  for (const button of [words("zones.edit.add"), words("zones.edit.edit"), "Actions", "More actions"]) {
    assert.equal(shows(button), false, button)
  }
  assert.equal(shows(words("zones.download")), true)
  assert.deepEqual(refused, [])
})

// A form reads a list of another section only where the account can see it, and says so where it cannot.
for (const [address, right, opens, choice] of [
  ["/rules/?tab=regex", ["blocking", "modify"], "rules.addRegex", null],
  ["/devices/?tab=groups", ["clients", "modify"], "devices.addGroup", "devices.form.namedLists"],
] as const) {
  test(`${address}: the form says that the account cannot see the list of another section`, async () => {
    const user = userEvent.setup()
    const account = limited([right])
    const { refused, settled } = open(address, account, { answer: examplesFor(account, OWN) })
    await user.click(await screen.findByRole("button", { name: words(opens) }))
    const form = await screen.findByRole("dialog")
    if (choice !== null) await user.click(within(form).getByRole("radio", { name: words(choice) }))
    await settled()
    assert.equal(within(form).queryAllByText(words("feedback.closedList")).length, 1)
    assert.deepEqual(refused, [])
  })
}

test("the field of the device on Search lists says that the account cannot see the devices", async () => {
  const user = userEvent.setup()
  const account = limited([["blocking", "view"]])
  const { refused } = open("/tools/search-lists/", account, { answer: examplesFor(account, OWN) })
  await user.click(await screen.findByRole("button", { name: words("search.devices.open") }))
  assert.equal(await screen.findByText(words("feedback.closedList")).then(Boolean), true)
  assert.deepEqual(refused, [])
})
