// "Change file and password" of the row of the password of the PKCS #12 file, on the tab Encryption
// of This node: PairDrawer of features/settings/pair-drawer.tsx, rendered in the whole form. The
// rules of the answers are pairOutcome of features/settings/pair-outcome.ts, with their own tests.
// These tests hold what the page adds: the one request that carries both, the reads after it, the
// refusal under the file, and the password in no other request. Each assert compares a text, a
// number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { SettingsForm } from "@/features/settings/form"

import { english, headersOf, json, problem, serverTag } from "../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => String(english(key))
const OLD = "/etc/tadoru/tls/old.p12"
const NEW = "/etc/tadoru/tls/next.p12"
const PASSWORD = "a long pass phrase"
const COMMAND = "api:4f1c0e2a9b7d3c51e8a6f402"

// node.toml and the password as the server holds them. `pair` answers each PUT /api/node/pkcs12 in
// turn, and a 200 moves the revision to the new file.
function playNode(pair: ((request: Request) => Response)[], tagged = true) {
  const node = { revision: 11, settings: { tls_listen: ["192.0.2.1:853"], tls_pkcs12_file: OLD } as object }
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/node" && request.method === "GET") {
      return json(node.settings, 200, tagged ? { etag: serverTag(node.revision) } : {})
    }
    if (path === "/api/node/secrets") {
      return json({ secrets: [{ name: "tls_pkcs12_password", set: true, readable: true, changed_at: 1_762_524_120 }] })
    }
    if (path === "/api/node/pkcs12" && request.method === "PUT") {
      const answer = pair.shift()?.(request)
      if (answer?.status === 200) {
        node.revision = 12
        node.settings = { tls_listen: ["192.0.2.1:853"], tls_pkcs12_file: NEW }
      }
      return answer
    }
    return undefined
  })
  return { calls, node }
}

const changed = () =>
  json({ command: COMMAND, reload: "served", revision: 12, warnings: [], waits_for_restart: ["udp_workers"] })

// The tab Encryption after its first read, with the drawer open.
async function openDrawer(pair: ((request: Request) => Response)[], tagged = true) {
  const user = userEvent.setup()
  const played = playNode(pair, tagged)
  const { queryClient } = renderPage(() => <SettingsForm file="node" />, {
    route: "settings/node",
    at: "/settings/node/?tab=encryption",
  })
  await documentSettled(queryClient, "loaded")
  await user.click(await screen.findByRole("button", { name: words("settings.pkcs12.button") }))
  const drawer = await screen.findByRole("dialog")
  return { ...played, user, drawer, queryClient }
}

async function sendPair(user: ReturnType<typeof userEvent.setup>, drawer: HTMLElement) {
  await user.type(within(drawer).getByLabelText(words("settings.pkcs12.file")), NEW)
  await user.type(within(drawer).getByLabelText(words("settings.pkcs12.password")), PASSWORD)
  await user.click(within(drawer).getByRole("button", { name: words("settings.pkcs12.save") }))
}

// The field of the form. A drawer that is open hides the page from the tree of roles.
const fileField = () =>
  screen.getByRole<HTMLInputElement>("textbox", {
    hidden: true,
    name: (name) => name.startsWith(words("settingsFields.node.tls_pkcs12_file.label")),
  })

test("a page that hides empties the password in the same turn, and the file stays", async () => {
  const { user, drawer } = await openDrawer([])
  const file = within(drawer).getByLabelText<HTMLInputElement>(words("settings.pkcs12.file"))
  const password = within(drawer).getByLabelText<HTMLInputElement>(words("settings.pkcs12.password"))
  await user.type(file, NEW)
  await user.type(password, PASSWORD)
  window.dispatchEvent(new Event("pagehide"))
  assert.equal(password.value, "")
  assert.equal(file.value, NEW)
})

test("the file and its password go in one request, and the page reads the node and its secrets again", async () => {
  const { user, drawer, calls } = await openDrawer([changed])
  assert.equal(fileField().value, OLD)
  await sendPair(user, drawer)
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer stays open"))
  const [sent, ...more] = callsTo(calls, "PUT", "/api/node/pkcs12")
  assert.equal(more.length, 0)
  assert.equal(sent?.init.body, JSON.stringify({ file: NEW, password: PASSWORD }))
  assert.equal(headersOf(sent).get("if-match"), serverTag(11))
  // No revision of the file alone and no write of the password alone.
  assert.equal(callsTo(calls, "PATCH", "/api/node").length, 0)
  assert.equal(callsTo(calls, "PUT", "/api/node/secrets/tls_pkcs12_password").length, 0)
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/node").length, 2))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/node/secrets").length, 2))
  await waitFor(() => assert.equal(fileField().value, NEW))
  await screen.findByText(words("settings.pkcs12.saved.served"))
  // The setting that waits for a restart gets the toast of a save.
  await screen.findByText("1 saved setting waits for a restart of the server.")
})

// The server opens the new file with the password before it writes anything, and names the file.
// Its words end with advice for the shell, so the line of the console comes first.
const ADVICE = "Set the password with tadoru secret set tls_pkcs12_password"
test("a password that does not open the file shows the refusal under the file, and changes nothing", async () => {
  const detail =
    "node.toml: tls_pkcs12_file names /etc/tadoru/tls/next.p12, which does not open: the password does not open " +
    `the file, or the file changed after it was written. ${ADVICE}, which asks the server while it runs`
  const refusal = () =>
    problem(422, { type: "/problems/invalid-configuration", title: "Refused", detail, setting: "tls_pkcs12_file" })
  const { user, drawer, calls } = await openDrawer([refusal])
  await sendPair(user, drawer)
  const file = within(drawer).getByLabelText<HTMLInputElement>(words("settings.pkcs12.file"))
  await waitFor(() => assert.equal(file.getAttribute("aria-invalid"), "true"))
  const shown = within(drawer).getByText(detail).closest("[data-slot=field-error]")
  assert.equal(shown?.closest("[data-slot=field]")?.contains(file), true)
  const lines = [...(shown?.querySelectorAll("p") ?? [])].map((line) => line.textContent ?? "")
  assert.deepEqual(lines, [words("settings.pkcs12.fileRefused"), detail])
  // No line of the drawer leads with the advice of the server.
  const text = drawer.textContent ?? ""
  assert.ok(text.indexOf(words("settings.pkcs12.fileRefused")) < text.indexOf(ADVICE))
  assert.equal(
    [...drawer.querySelectorAll("p")].some((line) => line.textContent?.startsWith(ADVICE)),
    false,
  )
  const password = within(drawer).getByLabelText<HTMLInputElement>(words("settings.pkcs12.password"))
  assert.equal(password.getAttribute("aria-invalid"), null)
  // The drawer keeps both values, so a fix of either one sends again.
  assert.deepEqual([file.value, password.value], [NEW, PASSWORD])
  assert.equal(screen.getByRole("dialog") !== null, true)
  // Nothing changed, so nothing reads again.
  assert.equal(callsTo(calls, "GET", "/api/node").length, 1)
  assert.equal(callsTo(calls, "GET", "/api/node/secrets").length, 1)
  assert.equal(callsTo(calls, "PATCH", "/api/node").length, 0)
  assert.equal(fileField().value, OLD)
})

// A stale tag reads node.toml again, and Try again sends the tag of that read. The password goes in
// the body of the two changes and in no other request: no address, no header, and no read.
test("the password is in no request but the change, also after a stale tag and Try again", async () => {
  const stale = () => problem(409, { type: "/problems/stale-revision", title: "Stale", detail: "the revision moved" })
  const { user, drawer, calls, node, queryClient } = await openDrawer([stale, changed])
  // Another admin saved node.toml in the meantime.
  node.revision = 12
  await sendPair(user, drawer)
  await within(drawer).findByText(words("settings.pkcs12.stale"))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/node").length, 2))
  await user.click(within(drawer).getByRole("button", { name: words("feedback.tryAgain") }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true, "the drawer stays open"))
  const changes = callsTo(calls, "PUT", "/api/node/pkcs12")
  assert.deepEqual(
    changes.map((call) => headersOf(call).get("if-match")),
    [serverTag(11), serverTag(12)],
  )
  for (const call of calls) {
    const headers = [...headersOf(call).values()]
    assert.equal(call.url.includes(encodeURIComponent(PASSWORD)) || call.url.includes(PASSWORD), false, call.url)
    assert.equal(
      headers.some((value) => value.includes(PASSWORD)),
      false,
      `a header of ${call.url}`,
    )
    const body = typeof call.init.body === "string" ? call.init.body : ""
    assert.equal(body.includes(PASSWORD), changes.includes(call), `the body of ${call.init.method} ${call.url}`)
  }
  // No change and no read in the cache keeps it.
  const cached = [
    ...queryClient
      .getMutationCache()
      .getAll()
      .map((mutation) => mutation.state.variables),
    ...queryClient
      .getQueryCache()
      .getAll()
      .map((query) => query.state.data),
  ]
  assert.equal(JSON.stringify(cached).includes(PASSWORD), false)
})

// After a save, the form has no tag until its read again answers. The change needs one, so the
// drawer sends nothing in the meantime.
test("the drawer sends nothing while the form has no tag of its read", async () => {
  const { user, drawer, calls } = await openDrawer([changed], false)
  await user.type(within(drawer).getByLabelText(words("settings.pkcs12.file")), NEW)
  await user.type(within(drawer).getByLabelText(words("settings.pkcs12.password")), `${PASSWORD}{Enter}`)
  const submit = within(drawer).getByRole("button", { name: words("settings.pkcs12.save") })
  assert.equal(submit.hasAttribute("disabled"), true)
  await user.click(submit)
  assert.equal(callsTo(calls, "PUT", "/api/node/pkcs12").length, 0)
  assert.equal(screen.getByRole("dialog") !== null, true)
})
