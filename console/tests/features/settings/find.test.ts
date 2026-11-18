import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"

import { MARK_MILLISECONDS, sectionId, settingId, settingRowId, settingStep } from "../../../features/settings/find.ts"
import { placeEntries } from "../../../lib/places/table.ts"
import { parseSearch } from "../../../lib/nav-target.ts"
import { ROOT } from "../../helpers.ts"

test("a setting on the open tab shows: its input, its row, then its section", () => {
  assert.deepEqual(settingStep("server", "zones.ns_ttl", "zones"), {
    kind: "show",
    focus: ["setting-server-zones-ns_ttl", "setting-server-zones-ns_ttl-row", "section-zones"],
    mark: ["setting-server-zones-ns_ttl-row", "section-zones"],
  })
})

test("a setting on another tab opens its tab first", () => {
  assert.deepEqual(settingStep("server", "zones.ns_ttl", "resolving"), { kind: "open", tab: "zones" })
  assert.deepEqual(settingStep("node", "quic_listen", "listening"), { kind: "open", tab: "encryption" })
  assert.deepEqual(settingStep("blocking", "block_v4", "lists"), { kind: "open", tab: "answers" })
})

test("a key that no field of the file holds is dropped", () => {
  assert.deepEqual(settingStep("server", "nothing", "resolving"), { kind: "drop" })
  // The key of another file.
  assert.deepEqual(settingStep("node", "zones.ns_ttl", "listening"), { kind: "drop" })
  assert.deepEqual(settingStep("server", "", "resolving"), { kind: "drop" })
})

test("the address of each setting of the search box leads to its own field", () => {
  const settings = placeEntries().filter((entry) => entry.kind === "setting")
  for (const entry of settings) {
    const [path = "", query = ""] = entry.href.split("?")
    const search = parseSearch(query)
    const file = path === "/settings/dns/" ? "server" : path === "/settings/node/" ? "node" : "blocking"
    assert.equal(search.setting, entry.key, entry.id)
    // The page opens the tab of the address, or its first tab, and the step then shows the setting.
    const step = settingStep(file, search.setting ?? "", search.tab ?? firstTab(file))
    assert.equal(step.kind, "show", entry.id)
  }
})

function firstTab(file: "server" | "node" | "blocking"): string {
  return { server: "resolving", node: "listening", blocking: "answers" }[file]
}

test("the ids of a setting and of its row and section", () => {
  assert.equal(settingId({ file: "node", key: "listen" }), "setting-node-listen")
  assert.equal(settingRowId({ file: "node", key: "listen" }), "setting-node-listen-row")
  assert.equal(sectionId("listeners"), "section-listeners")
})

test("the mark of the style sheet lasts as long as the timer of the form", () => {
  const css = readFileSync(join(ROOT, "app/globals.css"), "utf8")
  assert.match(css, new RegExp(`\\[data-found\\] \\{\\s*animation: found-fade ${MARK_MILLISECONDS / 1000}s`))
  // Under reduced motion, the mark stays still.
  assert.match(
    css,
    /prefers-reduced-motion: reduce\) \{\s*\[data-found\] \{\s*animation: none;\s*background-color: var\(--accent\);/,
  )
})

test("the form acts on ?setting= and the settings routes read it", () => {
  const form = readFileSync(join(ROOT, "features/settings/form.tsx"), "utf8")
  assert.match(form, /useFind\(file, active\)/)
  const router = readFileSync(join(ROOT, "app/router.tsx"), "utf8")
  assert.equal(router.match(/validateSearch: settingsSearch/g)?.length, 3)
  assert.match(router, /textKeys\(search, \["tab", "setting"\]\)/)
})

// A secret is no field, but the search box finds it: its tab opens, and its first button takes the
// focus, else its row (docs/07-parity/01-new-settings.md, "The secret").
test("settingStep opens the tab of a secret, then focuses its button, its row or its section", () => {
  assert.deepEqual(settingStep("node", "tls_pkcs12_password", "listening"), { kind: "open", tab: "encryption" })
  const field = { file: "node" as const, key: "tls_pkcs12_password" }
  assert.deepEqual(settingStep("node", "tls_pkcs12_password", "encryption"), {
    kind: "show",
    focus: [settingId(field), settingRowId(field), sectionId("encrypted")],
    mark: [settingRowId(field), sectionId("encrypted")],
  })
  assert.deepEqual(settingStep("server", "tls_pkcs12_password", "resolving"), { kind: "drop" })
})
