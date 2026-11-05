import assert from "node:assert/strict"
import { test } from "node:test"

import { QueryObserver } from "@tanstack/query-core"

import { makeQueryClient } from "../../../lib/api/query-client.ts"
import { setupQuery } from "../../../lib/api/setup.ts"
import { focusesUser, type SetupView, setupView } from "../../../features/session/setup-view.ts"
import { json, problem, stubFetch } from "../../helpers.ts"

// The views that the login and setup pages show while one observer of the query of the setup
// state watches it, from the first one to the one after the read.
async function viewsOf(answer: () => Response): Promise<{ views: SetupView[]; calls: number }> {
  const { calls, send } = stubFetch(answer)
  const client = makeQueryClient()
  const observer = new QueryObserver(client, setupQuery(send))
  const views: SetupView[] = [setupView(observer.getCurrentResult())]
  const done = new Promise<void>((resolve) => {
    const stop = observer.subscribe((result) => {
      views.push(setupView(result))
      if (result.status !== "pending") {
        stop()
        resolve()
      }
    })
  })
  await done
  return { views: views.filter((view, index) => view !== views[index - 1]), calls: calls.length }
}

test("the pages show reading, then the state of GET /api/setup", async () => {
  assert.deepEqual(await viewsOf(() => json({ needed: false })), { views: ["reading", "done"], calls: 1 })
  assert.deepEqual((await viewsOf(() => json({ needed: true, token_usable: true }))).views, ["reading", "needed"])
  assert.deepEqual((await viewsOf(() => json({ needed: true }))).views, ["reading", "needed"])
  assert.deepEqual((await viewsOf(() => json({ needed: true, token_usable: false }))).views, ["reading", "new-token"])
})

// A failed read, or a server older than the route, shows what the pages showed before the route.
test("a failed read of the setup state shows the pages as before the route", async () => {
  assert.deepEqual((await viewsOf(() => problem(404, { type: "about:blank", title: "Not Found" }))).views, [
    "reading",
    "unknown",
  ])
  assert.deepEqual((await viewsOf(() => json({ token_usable: true }))).views, ["reading", "unknown"])
})

// The login page links to the setup page. The setup page opens right after the login page goes, so
// its observer meets the answer of the login page. It shows its own read, not that answer.
test("a page opened right after the other shows reading until its own read", async () => {
  let reads = 0
  const { send } = stubFetch(() => json({ needed: ++reads === 1 }))
  const client = makeQueryClient()
  const login = new QueryObserver(client, setupQuery(send))
  const shown = new Promise<void>((resolve) => {
    const stop = login.subscribe((result) => {
      if (result.status === "success") {
        assert.equal(setupView(result), "needed")
        stop()
        resolve()
      }
    })
  })
  await shown
  const setup = new QueryObserver(client, setupQuery(send))
  const views: SetupView[] = []
  const done = new Promise<void>((resolve) => {
    const stop = setup.subscribe((result) => {
      views.push(setupView(result))
      if (result.fetchStatus === "idle") {
        stop()
        resolve()
      }
    })
  })
  views.unshift(setupView(setup.getCurrentResult()))
  await done
  assert.deepEqual(
    views.filter((view, index) => view !== views[index - 1]),
    ["reading", "done"],
  )
  assert.equal(reads, 2)
})

test("the login page focuses the user name once the user can log in, with a fine pointer", () => {
  assert.equal(focusesUser("done", true), true)
  assert.equal(focusesUser("unknown", true), true)
})

test("the login page leaves the focus while the view reads, or while setup is needed", () => {
  for (const view of ["reading", "needed", "new-token"] as const) assert.equal(focusesUser(view, true), false, view)
})

test("the login page leaves the focus with a coarse pointer", () => {
  for (const view of ["reading", "unknown", "needed", "new-token", "done"] as const) {
    assert.equal(focusesUser(view, false), false, view)
  }
})
