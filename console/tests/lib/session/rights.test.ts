import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import {
  can,
  canSomeZone,
  canZone,
  hasNoRight,
  type Level,
  LEVELS,
  type Section,
  SECTIONS,
} from "../../../lib/session/rights.ts"
import { isAdmin, type Session } from "../../../lib/session/store.ts"
import { ROOT, sessionOf } from "../../helpers.ts"

const EVERY_LEVEL: readonly Level[] = ["view", "modify", "delete"]

// What the session can do, as "section level" for each pair that the console can ask.
const allowed = (session: Session | null) =>
  SECTIONS.flatMap((section) =>
    EVERY_LEVEL.filter((level) => can(session, section, level)).map((level) => `${section} ${level}`),
  )

// The rights that the server gives each role with no group and no own right (Rights::of_role).
const VIEWER = ["zones", "blocking", "clients", "resolver", "node", "cache", "queries", "history"].map(
  (section) => `${section} view`,
)
const OPERATOR = [
  "zones view",
  "zones modify",
  "zones delete",
  ...["blocking", "clients", "resolver", "node", "cache"].flatMap((section) => [
    `${section} view`,
    `${section} modify`,
  ]),
  "queries view",
  "queries delete",
  "logs view",
  "dns_client modify",
  "history view",
  "history modify",
]

test("a session with no rights, of an older server, can do what its role can", () => {
  assert.deepEqual(allowed(sessionOf("admin")), OPERATOR)
  assert.deepEqual(allowed(sessionOf("operator")), OPERATOR)
  assert.deepEqual(allowed(sessionOf("viewer")), VIEWER)
  assert.deepEqual(allowed(sessionOf("limited")), [])
  assert.deepEqual(allowed(null), [])
})

// The table of the levels is a copy of the one of the server, so the test reads the server.
test("each section has the levels that the server gives it", () => {
  const source = readFileSync(join(ROOT, "..", "crates", "core", "src", "rights.rs"), "utf8")
  const labels = new Map([...source.matchAll(/Self::(\w+) => "(\w+)"/g)].map((match) => [match[1], match[2]]))
  const body = /fn levels\(self\)[^{]*\{([\s\S]*?)\n {4}\}/.exec(source)?.[1] ?? ""
  const found = new Map<string, string[]>()
  for (const [, names = "", levels = ""] of body.matchAll(/((?:\|?\s*Self::\w+\s*)+)=> &\[([^\]]*)\]/g)) {
    for (const [, name] of names.matchAll(/Self::(\w+)/g)) {
      found.set(
        String(labels.get(name)),
        [...levels.matchAll(/Level::(\w+)/g)].map((match) => String(labels.get(match[1]))),
      )
    }
  }
  assert.equal(found.size, 10)
  assert.deepEqual(Object.fromEntries(found), LEVELS)
})

test("the rights decide, and not the role", () => {
  assert.deepEqual(allowed(sessionOf("admin", {})), [])
  assert.deepEqual(allowed(sessionOf("operator", { sections: [{ section: "cache", level: "view" }] })), ["cache view"])
  assert.deepEqual(allowed(sessionOf("viewer", { admin: true })), OPERATOR)
})

test("every right on every section makes no admin, and an admin of a group is one", () => {
  const sections = SECTIONS.map((section) => ({ section, level: String(LEVELS[section].at(-1)) }))
  const zones = [{ zone: "home.lan.", level: "delete" }]
  const whole = sessionOf("limited", { sections, zones })
  assert.deepEqual(allowed(whole), OPERATOR)
  assert.equal(isAdmin(whole), false)
  assert.equal(isAdmin(sessionOf("operator")), false)
  assert.equal(isAdmin(sessionOf("viewer", { admin: true })), true)
})

test("a level holds the levels before it, and no level after it", () => {
  const on = (level: string) => sessionOf("limited", { sections: [{ section: "zones", level }] })
  assert.deepEqual(allowed(on("view")), ["zones view"])
  assert.deepEqual(allowed(on("modify")), ["zones view", "zones modify"])
  assert.deepEqual(allowed(on("delete")), ["zones view", "zones modify", "zones delete"])
  assert.deepEqual(allowed(sessionOf("limited", { sections: [{ section: "queries", level: "delete" }] })), [
    "queries view",
    "queries delete",
  ])
})

test("a section, a level or an entry that the console does not know gives nothing, and hides nothing", () => {
  const odd = [
    { section: "cluster", level: "view" },
    { section: "zones", level: "own" },
    { section: "zones", level: "toString" },
    { section: "constructor", level: "view" },
    { section: "cache", level: "view" },
  ]
  const session = sessionOf("limited", { sections: odd, zones: [{ zone: "home.lan.", level: "own" }] })
  assert.deepEqual(allowed(session), ["cache view"])
  assert.equal(canZone(session, "home.lan.", "view"), false)
  assert.equal(canSomeZone(session, "view"), false)
  assert.equal(can(session, "cluster" as Section, "view"), false)
  assert.equal(can(session, "constructor" as Section, "view"), false)
  assert.equal(can(session, "cache", "own" as Level), false)
})

test("a right on one zone holds for that zone alone, in any spelling of its name", () => {
  const session = sessionOf("limited", { zones: [{ zone: "home.lan.", level: "modify" }] })
  for (const name of ["home.lan.", "home.lan", "Home.LAN."]) {
    assert.equal(canZone(session, name, "view"), true, name)
    assert.equal(canZone(session, name, "modify"), true, name)
    assert.equal(canZone(session, name, "delete"), false, name)
  }
  for (const name of ["sub.home.lan.", "lan.", "xhome.lan.", ".", ""]) {
    assert.equal(canZone(session, name, "view"), false, name)
  }
  assert.deepEqual(allowed(session), [])
  assert.equal(canSomeZone(session, "modify"), true)
  assert.equal(canSomeZone(session, "delete"), false)
})

test("a right on the root zone says nothing of the zones below it", () => {
  const session = sessionOf("limited", { zones: [{ zone: ".", level: "view" }] })
  assert.equal(canZone(session, ".", "view"), true)
  assert.equal(canZone(session, "home.lan.", "view"), false)
})

test("a right on the section holds for each zone, and a higher right on one zone adds to it", () => {
  const session = sessionOf("viewer", {
    sections: [{ section: "zones", level: "view" }],
    zones: [{ zone: "home.lan.", level: "delete" }],
  })
  assert.equal(canZone(session, "other.lan.", "view"), true)
  assert.equal(canZone(session, "other.lan.", "modify"), false)
  assert.equal(canZone(session, "home.lan.", "delete"), true)
  assert.equal(canSomeZone(session, "view"), true)
  assert.equal(canZone(sessionOf("limited", { admin: true }), "home.lan.", "delete"), true)
  assert.equal(canZone(sessionOf("viewer"), "home.lan.", "view"), true)
  assert.equal(canZone(null, "home.lan.", "view"), false)
})

test("only an account with no right that the console knows has no right", () => {
  assert.equal(hasNoRight(sessionOf("limited", {})), true)
  assert.equal(hasNoRight(sessionOf("limited")), true)
  assert.equal(hasNoRight(sessionOf("limited", { sections: [{ section: "cluster", level: "view" }] })), true)
  assert.equal(hasNoRight(sessionOf("limited", { sections: [{ section: "dns_client", level: "modify" }] })), false)
  assert.equal(hasNoRight(sessionOf("limited", { zones: [{ zone: "home.lan.", level: "view" }] })), false)
  assert.equal(hasNoRight(sessionOf("limited", { admin: true })), false)
  assert.equal(hasNoRight(sessionOf("viewer")), false)
})
