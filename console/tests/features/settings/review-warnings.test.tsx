// The warnings of the server in the review of a settings form, before the save. The page sends the
// dry run as the review opens, and the answer lists the warnings of the whole configuration.
// Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { SettingsForm } from "@/features/settings/form"

import { english, json, serverTag } from "../../helpers.ts"
import { documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))

const REACH = "Zones take the default of query_from"
const RANGES = [1, 2, 3, 4, 5, 6, 7, 8].map((at) => `allow_recursion allows 10.${at}.0.0/16`)
const WARNINGS = [
  {
    file: "server.toml",
    code: "more",
    detail: "6 more warnings are not listed one by one. Fix the ones above first",
  },
  { file: "server.toml", code: "zone_reach_default", detail: REACH },
  ...RANGES.map((detail) => ({ file: "node.toml", code: "exposure_private_range", detail })),
]

test("the review of This node counts the warnings above the changes, lists them below, and still saves", async () => {
  const user = userEvent.setup()
  let saves = 0
  serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/node/check") {
      return json({ results_owed: false, revision: 41, unchanged: false, waits_for_restart: [], warnings: WARNINGS })
    }
    if (path !== "/api/node") return undefined
    if (request.method === "GET") return json({ outbound_proxy_for: ["acme"] }, 200, { etag: serverTag(41) })
    saves += 1
    return json({ command: "api:1", revision: 42, warnings: WARNINGS })
  })
  const { queryClient } = renderPage(() => <SettingsForm file="node" />, {
    route: "settings/node",
    at: "/settings/node/",
  })
  await documentSettled(queryClient, "loaded")
  const name = words("settingsFields.node.outbound_proxy_for.choices.blocklists")
  await user.click(await screen.findByRole("checkbox", { name }))
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  const drawer = await screen.findByRole("dialog")
  await within(drawer).findByText(words("settings.check.accepted_one"))
  const answer = within(drawer).getByRole("status").textContent ?? ""
  assert.equal(answer.includes(words("settings.check.warns").replace("{{count, number}}", "8")), true, answer)
  assert.equal(answer.includes("allow_recursion"), false, "a warning is in the live region")
  const items = within(drawer).getAllByRole("listitem")
  assert.deepEqual(
    items.map((item) => item.textContent),
    RANGES.map((detail) => `${detail}.`),
  )
  const table = within(drawer).getByRole("table")
  const after = items.map((item) => table.compareDocumentPosition(item) === Node.DOCUMENT_POSITION_FOLLOWING)
  assert.equal(after.includes(false), false, "a warning is not below the changes")
  // The line of the cut comes last, in the words of the console.
  const cut = within(drawer).getByText(words("settings.check.warningsCut"))
  assert.equal(items.at(-1)?.compareDocumentPosition(cut), Node.DOCUMENT_POSITION_FOLLOWING)
  assert.equal(drawer.textContent?.includes("Fix the ones above"), false, "the words of the entry more show")
  const save = within(drawer).getByRole("button", { name: words("settings.save") })
  assert.equal(save.hasAttribute("disabled"), false, "a warning locks the save")
  await user.click(save)
  await screen.findByText(words("settings.savedAs").replace("{{revision}}", "42"))
  assert.equal(saves, 1)
  // The review is gone, and the toast of the save does not repeat the warnings.
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  assert.equal(document.body.textContent?.includes("allow_recursion"), false, "a warning shows after the save")
})
