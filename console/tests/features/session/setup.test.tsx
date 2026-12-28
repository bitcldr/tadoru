// The form of the setup page when the browser hides the page, in the whole console on a stub of the server.
// Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { createMemoryHistory, RouterProvider } from "@tanstack/react-router"
import { act, cleanup, render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { afterEach, test, vi } from "vitest"

import { makeRouter } from "@/app/router"
import { makeQueryClient } from "@/lib/api/query-client"
import * as session from "@/lib/session/store"

import { json, problem } from "../../helpers.ts"
import { callsTo, serve } from "../../render-page.tsx"

const TOKEN = "the setup token of the test"
const PASSWORD = "a long enough passphrase"

afterEach(() => {
  cleanup()
  session.clear()
  vi.unstubAllGlobals()
})

// Opens the setup page and fills in its form. `answer` is the one of the setup.
async function openSetup(answer: () => Promise<Response>) {
  const net = serve((request, path) => {
    if (path === "/api/setup") return request.method === "POST" ? answer() : json({ needed: true })
    return path === "/api/session" ? problem(401, { type: "about:blank", title: "No session" }) : undefined
  })
  session.clear(undefined, "start")
  const queryClient = makeQueryClient()
  const router = makeRouter(queryClient)
  router.update({ ...router.options, history: createMemoryHistory({ initialEntries: ["/setup/"] }) })
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  )
  const user = userEvent.setup()
  await user.type(await screen.findByLabelText("Setup token"), TOKEN)
  await user.type(screen.getByLabelText("User name"), "alice")
  await user.type(screen.getByLabelText("Password"), PASSWORD)
  const setups = () => callsTo(net.calls, "POST", "/api/setup")
  return { user, router, setups }
}

const value = (label: string) => screen.getByLabelText<HTMLInputElement>(label).value
const hidePage = () => void window.dispatchEvent(new Event("pagehide"))

test("a page that hides empties the setup token and the password in the same turn, and keeps the name", async () => {
  await openSetup(() => Promise.reject(new Error("no setup is sent")))
  hidePage()
  assert.equal(value("Setup token"), "")
  assert.equal(value("Password"), "")
  assert.equal(value("User name"), "alice")
})

test("a setup that is on its way when the page hides ends as usual", async () => {
  let give: (answer: Response) => void = () => undefined
  const { user, router, setups } = await openSetup(() => new Promise((done) => (give = done)))
  await user.click(screen.getByRole("button", { name: "Make the administrator" }))
  await waitFor(() => assert.equal(setups().length, 1))
  hidePage()
  assert.equal(value("Setup token"), "")
  assert.equal(setups()[0]?.init.signal?.aborted ?? false, false)
  await act(async () => give(json({ id: "1", user: "alice", role: "admin" }, 201)))
  await waitFor(() => assert.equal(router.state.location.pathname, "/login/"))
  assert.equal(setups().length, 1)
  assert.deepEqual(JSON.parse(String(setups()[0]?.init.body)), { token: TOKEN, user: "alice", password: PASSWORD })
})
