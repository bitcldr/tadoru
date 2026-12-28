// The row of a secret, SecretRow of features/settings/secret.tsx, rendered. The rules of the row
// are secretRow and readsSecrets of features/settings/secret-row.ts, with their own tests. These
// tests hold what the component adds: the one password input of its drawer, the write that leaves
// the value in no mutation of the cache (runSecret), the read that a viewer never sends, and the
// two columns of a field. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { CONTROL, LABEL, ROW, TEXT } from "@/features/settings/field"
import { SecretRow } from "@/features/settings/secret"
import { makeQueryClient } from "@/lib/api/query-client"
import { SECRETS } from "@/lib/drafts/fields"
import type { Role } from "@/lib/session/store"

import { english, json, sessionOf } from "../../helpers.ts"
import { callsTo, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))
const SECRET = SECRETS.find((secret) => secret.name === "tls_pkcs12_password")
const PASSWORD = "a long pass phrase"

// The row for the role. The server holds the secret, not set, and takes each write.
function shown(role: Role) {
  assert.ok(SECRET !== undefined)
  const { calls } = serve((request, path) => {
    if (path === "/api/node/secrets") {
      return json({ secrets: [{ name: SECRET.name, set: false, readable: true }] })
    }
    if (path === `/api/node/secrets/${SECRET.name}` && request.method === "PUT") return json({ reload: "served" })
    return undefined
  })
  const client = makeQueryClient()
  render(
    <QueryClientProvider client={client}>
      <SecretRow secret={SECRET} session={sessionOf(role)} />
    </QueryClientProvider>,
  )
  return { calls, client, label: words(`settingsFields.node.${SECRET.name}.label`) }
}

test("the drawer has one password input that no browser fills in, and the write keeps the value nowhere", async () => {
  const user = userEvent.setup()
  const { calls, client } = shown("admin")
  await user.click(await screen.findByRole("button", { name: words("settings.secret.setButton") }))
  const drawer = await screen.findByRole("dialog")
  const inputs = drawer.querySelectorAll("input")
  assert.equal(inputs.length, 1)
  assert.equal(inputs[0]?.getAttribute("type"), "password")
  assert.equal(inputs[0]?.getAttribute("autocomplete"), "new-password")
  await user.type(within(drawer).getByLabelText(words("settings.secret.newPassword")), PASSWORD)
  await user.click(within(drawer).getByRole("button", { name: words("settings.secret.save") }))
  await waitFor(() => assert.equal(callsTo(calls, "PUT", `/api/node/secrets/${SECRET?.name}`).length, 1))
  const [sent] = callsTo(calls, "PUT", `/api/node/secrets/${SECRET?.name}`)
  assert.equal(sent?.init.body, JSON.stringify({ value: PASSWORD }))
  // runSecret resets the mutation after its answer, and the cache drops it, so no observer of the
  // cache keeps the value.
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer stays open"))
  const kept = client
    .getMutationCache()
    .getAll()
    .map((mutation) => JSON.stringify(mutation.state.variables ?? null))
  assert.deepEqual(
    kept.filter((variables) => variables.includes(PASSWORD)),
    [],
  )
})

test("a page that hides empties the typed password in the same turn", async () => {
  const user = userEvent.setup()
  shown("admin")
  await user.click(await screen.findByRole("button", { name: words("settings.secret.setButton") }))
  const drawer = await screen.findByRole("dialog")
  const input = within(drawer).getByLabelText<HTMLInputElement>(words("settings.secret.newPassword"))
  await user.type(input, PASSWORD)
  // The browser can stop the page right after the event, so nothing waits here.
  window.dispatchEvent(new Event("pagehide"))
  assert.equal(input.value, "")
})

test("a viewer sends no read of the secrets, and sees who can see the state", async () => {
  const { calls } = shown("viewer")
  await screen.findByText(words("settings.secret.viewer"))
  assert.equal(callsTo(calls, "GET", "/api/node/secrets").length, 0)
})

test("an operator reads the secrets, and the row takes the two columns of a field", async () => {
  const { calls, label } = shown("operator")
  await screen.findByText(words("settings.secret.adminOnly"))
  assert.equal(callsTo(calls, "GET", "/api/node/secrets").length, 1)
  const row = screen.getByRole("group", { name: label })
  assert.equal(row.getAttribute("class")?.includes(ROW), true)
  assert.deepEqual(
    [...row.children].slice(0, 3).map((part) => part.getAttribute("class")),
    [LABEL, CONTROL, TEXT],
  )
})
