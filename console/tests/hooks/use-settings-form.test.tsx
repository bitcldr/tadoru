// useSettingsForm of features/settings/use-settings-form.ts, on server.toml as the DNS page runs it,
// and on blocking.toml as the Blocking page runs it. The rules under the hook are pure functions of
// lib/drafts/ and features/settings/, with their own tests. These tests hold what the hook adds:
// the read that gives the draft, the edits, a refusal under its field, a read again under the
// edits, the dry run of the review, the save and its toasts. The server is a stub of fetch behind
// the API client.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, renderHook, waitFor } from "@testing-library/react"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { BLOCKING_SCOPE } from "@/features/settings/blocking"
import { useSettingsForm } from "@/features/settings/use-settings-form"
import i18n from "@/i18n"
import { makeQueryClient } from "@/lib/api/query-client"
import type { SettingsFile } from "@/lib/drafts/fields"

import { type Call, headersOf, json, problem, serverTag, stubFetch } from "../helpers.ts"

// The leave guard of contexts/unsaved.tsx sits on the router. The tests keep the counts that the
// hook gives it, and each toast that the hook shows.
const seen = vi.hoisted(() => ({ counts: [] as number[], toasts: [] as [string, string][] }))
vi.mock("@/contexts/unsaved", () => ({ useUnsaved: (count: number) => seen.counts.push(count) }))
vi.mock("sonner", () => {
  const kind = (name: string) => (message: string) => void seen.toasts.push([name, message])
  return { toast: { success: kind("success"), info: kind("info"), warning: kind("warning"), error: kind("error") } }
})

const BASE = { max_retries: 2, cache_bytes: 1024, forwarders: ["1.1.1.1"] }
const BLOCKING = { mode: "address", block_v4: "0.0.0.0", block_v6: null, refresh_hours: 24 }

// A 422 of the server that names a setting.
const refusing = (setting: string) => () =>
  problem(422, { type: "/problems/invalid-configuration", title: "Invalid", detail: "is out of range", setting })

// The file as the server holds it. GET /api/<file> gives the settings with the tag of their
// revision. POST /api/<file>/check gives `check` where a test sets one, and else accepts the body.
// PATCH /api/<file> gives `patch` where a test sets one, and else saves the body. `hold` holds the
// answers of the next calls of a method, and gives the function that lets them go.
function playServer(file: SettingsFile, start: Record<string, unknown>) {
  const gates: Record<string, Promise<void> | undefined> = {}
  const hold = (method: string) => {
    let open: () => void = () => undefined
    gates[method] = new Promise((resolve) => (open = resolve))
    return () => {
      gates[method] = undefined
      open()
    }
  }
  const server = {
    settings: { ...start },
    revision: 3,
    check: null as (() => Response) | null,
    patch: null as (() => Response) | null,
    hold,
  }
  const answer = (call: Call | undefined): Response => {
    const method = call?.init.method
    if (method === "GET" && call?.url === `/api/${file}`) {
      return json(server.settings, 200, { etag: serverTag(server.revision) })
    }
    if (method === "POST" && call?.url === `/api/${file}/check`) {
      if (server.check) return server.check()
      return json({ revision: server.revision, unchanged: false, waits_for_restart: [], results_owed: false })
    }
    if (method === "PATCH" && call?.url === `/api/${file}`) {
      if (server.patch) return server.patch()
      server.settings = { ...server.settings, ...(JSON.parse(String(call.init.body)) as object) }
      server.revision += 1
      return json({ revision: server.revision })
    }
    return problem(404, { type: "about:blank", title: "Not Found" })
  }
  const net = stubFetch(() => answer(net.calls.at(-1)))
  const send = async (input: RequestInfo | URL) => {
    const gate = gates[(input as Request).method]
    const response = await net.send(input)
    await gate
    return response
  }
  vi.stubGlobal("fetch", send)
  return { server, calls: net.calls }
}

type Form = ReturnType<typeof useSettingsForm>

// The form after its first read. `rescope` renders the hook again with another scope, as a page
// does when its fields change.
async function opened(file: SettingsFile = "server", start: Record<string, unknown> = BASE, scope?: string[]) {
  seen.counts.length = 0
  seen.toasts.length = 0
  const { server, calls } = playServer(file, start)
  const client = makeQueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={client}>{children}</QueryClientProvider>
  )
  const { result, rerender } = renderHook((keys: string[] | undefined) => useSettingsForm(file, keys), {
    wrapper,
    initialProps: scope,
  })
  await waitFor(() => assert.notEqual(result.current.draft, null))
  return { server, calls, form: () => result.current, rescope: (keys: string[]) => rerender(keys) }
}

const sent = (calls: Call[], method: string) => calls.filter((call) => call.init.method === method)
// Each check that went out has stopped.
function stopped(calls: Call[]): boolean {
  const checks = sent(calls, "POST")
  return checks.length > 0 && checks.every((call) => call.init.signal?.aborted === true)
}
const showing = () =>
  vi.fn<(revision: number) => { label: string; onClick: () => void }>(() => ({
    label: "Open",
    onClick: () => undefined,
  }))

async function readAgain(form: () => Form, calls: Call[]) {
  const before = sent(calls, "GET").length
  act(() => form().readAgain())
  await waitFor(() => assert.equal(sent(calls, "GET").length, before + 1))
  await waitFor(() => assert.equal(form().reading, false))
}

test("the first read gives the draft, with its tag and no change", async () => {
  const { calls, form } = await opened()
  assert.equal(form().draft?.etag, serverTag(3))
  assert.deepEqual(form().draft?.base, BASE)
  assert.equal(form().count, 0)
  assert.deepEqual(
    calls.map((call) => `${call.init.method} ${call.url}`),
    ["GET /api/server"],
  )
})

test("an edit counts, tells the leave guard, and Discard takes it back", async () => {
  const { form } = await opened()
  act(() => form().edit("max_retries", "4"))
  assert.deepEqual(form().draft?.edits, { max_retries: "4" })
  assert.equal(form().count, 1)
  assert.equal(seen.counts.at(-1), 1, "the leave guard does not know the change")
  act(() => form().discard())
  assert.equal(form().count, 0)
  assert.equal(seen.counts.at(-1), 0)
})

test("a save sends the changed setting with the tag and a key, toasts its revision, and the read after it shows no change", async () => {
  const { calls, form } = await opened()
  const show = showing()
  act(() => form().edit("max_retries", "4"))
  await act(() => form().save(show))
  const [patch] = sent(calls, "PATCH")
  assert.equal(headersOf(patch).get("if-match"), serverTag(3))
  assert.ok(headersOf(patch).get("idempotency-key"), "the save sends no key")
  assert.deepEqual(JSON.parse(String(patch?.init.body)), { max_retries: 4 })
  assert.deepEqual(show.mock.calls, [[4]])
  assert.deepEqual(
    seen.toasts.map(([kind]) => kind),
    ["success"],
  )
  // The save marks server.toml stale, and the form reads it again.
  await waitFor(() => assert.equal(form().draft?.etag, serverTag(4)))
  assert.equal(form().draft?.base.max_retries, 4)
  assert.equal(form().count, 0)
  assert.equal(form().refusal, null)
})

// ADR-023: the key stays on the draft until the outcome is known.
test("a save with no answer keeps its key, and the next save sends the same key", async () => {
  const { server, calls, form } = await opened()
  act(() => form().edit("max_retries", "4"))
  server.patch = () => problem(409, { type: "/problems/unfinished", title: "Unfinished" })
  await act(() => form().save(showing()))
  assert.equal(form().unknown, true)
  assert.deepEqual(
    seen.toasts.map(([kind]) => kind),
    ["error"],
  )
  server.patch = null
  await act(() => form().save(showing()))
  const [first, second] = sent(calls, "PATCH")
  assert.ok(headersOf(first).get("idempotency-key"))
  assert.equal(headersOf(second).get("idempotency-key"), headersOf(first).get("idempotency-key"))
  assert.equal(form().unknown, false)
})

test("a refused save shows under its field, an edit of another field keeps it, and an edit of that field clears it", async () => {
  const { server, form } = await opened()
  act(() => form().edit("max_retries", "4"))
  server.patch = refusing("max_retries")
  await act(() => form().save(showing()))
  assert.equal(form().refusal?.field, "max_retries")
  assert.equal(form().refusal?.problem.detail, "is out of range")
  assert.deepEqual(form().draft?.edits, { max_retries: "4" }, "the refusal dropped the edit")
  act(() => form().edit("cache_bytes", "2048"))
  assert.equal(form().refusal?.field, "max_retries")
  act(() => form().edit("max_retries", "5"))
  assert.equal(form().refusal, null)
})

// blocking.toml: a mode away from `address` puts null in an address that holds a value, and hides
// both addresses.
test("on blocking.toml, a mode back to address that puts the refused address back clears the refusal", async () => {
  const { server, form } = await opened("blocking", BLOCKING, [...BLOCKING_SCOPE])
  act(() => form().edit("mode", "zero"))
  assert.equal(form().draft?.edits.block_v4, null, "the rule kept the address")
  server.patch = refusing("block_v4")
  await act(() => form().save(showing()))
  assert.equal(form().refusal?.field, "block_v4")
  // The address shows again, so only the change that the rule made clears the refusal.
  act(() => form().edit("mode", "address"))
  assert.equal(form().draft?.edits.block_v4, undefined)
  assert.equal(form().refusal, null)
})

test("on blocking.toml, a mode that hides the refused address clears the refusal", async () => {
  const { server, form } = await opened("blocking", BLOCKING, [...BLOCKING_SCOPE])
  act(() => form().edit("refresh_hours", "12"))
  server.patch = refusing("block_v6")
  await act(() => form().save(showing()))
  assert.equal(form().refusal?.field, "block_v6")
  act(() => form().edit("mode", "zero"))
  assert.equal(form().draft?.edits.block_v6, undefined, "the rule changed the address")
  assert.equal(form().refusal, null)
})

test("a read again of another setting keeps the edit, and takes the new base and tag together", async () => {
  const { server, calls, form } = await opened()
  act(() => form().edit("max_retries", "4"))
  server.settings = { ...server.settings, cache_bytes: 2048 }
  server.revision = 5
  await readAgain(form, calls)
  assert.deepEqual(form().draft?.edits, { max_retries: "4" })
  assert.equal(form().draft?.base.cache_bytes, 2048)
  assert.equal(form().draft?.etag, serverTag(5))
  assert.deepEqual(form().conflicts, [])
  // The review is closed, so the read sends no check.
  assert.equal(sent(calls, "POST").length, 0)
  assert.equal(form().check, null)
})

test("a read again of the edited setting waits for a pick, and the save after the pick sends the new tag", async () => {
  const { server, calls, form, rescope } = await opened()
  act(() => form().edit("max_retries", "4"))
  server.settings = { ...server.settings, max_retries: 6 }
  server.revision = 5
  await readAgain(form, calls)
  assert.deepEqual(form().merged, ["max_retries"])
  assert.deepEqual(form().waiting, ["max_retries"])
  assert.deepEqual(seen.toasts, [["info", i18n.t("settings.merged", { revision: 5 })]])
  assert.equal(sent(calls, "POST").length, 0)
  assert.equal(form().check, null)
  // New fields land the same answer again, which would merge nothing and clear the merged keys.
  rescope(["max_retries", "cache_bytes"])
  assert.deepEqual(form().merged, ["max_retries"])
  await act(() => form().save(showing()))
  assert.equal(sent(calls, "PATCH").length, 0, "the save did not wait for the pick")
  act(() => form().pick("max_retries", "mine"))
  assert.deepEqual(form().waiting, [])
  await act(() => form().save(showing()))
  const [patch] = sent(calls, "PATCH")
  assert.equal(headersOf(patch).get("if-match"), serverTag(5))
  assert.deepEqual(JSON.parse(String(patch?.init.body)), { max_retries: 4 })
})

// ADR-036: the save after a check of the same body sends the key of the check.
// A refused save reads nothing again, so only the save itself ends the check.
test("the check of the review answers, and the save after it sends its key and ends it", async () => {
  const { server, calls, form } = await opened()
  act(() => form().edit("max_retries", "4"))
  await act(() => form().startCheck())
  assert.equal(form().check?.kind, "accepted")
  const [check] = sent(calls, "POST")
  assert.equal(headersOf(check).get("if-match"), serverTag(3))
  server.patch = refusing("max_retries")
  await act(() => form().save(showing()))
  assert.equal(form().refusal?.field, "max_retries")
  assert.equal(form().check, null)
  const [patch] = sent(calls, "PATCH")
  assert.equal(headersOf(patch).get("idempotency-key"), headersOf(check).get("idempotency-key"))
})

test("a read while the review is open checks again, and a close turns the refused field into the refusal", async () => {
  const { server, calls, form, rescope } = await opened()
  act(() => form().edit("max_retries", "4"))
  await act(() => form().startCheck())
  server.check = refusing("max_retries")
  server.settings = { ...server.settings, cache_bytes: 4096 }
  server.revision = 4
  act(() => form().readAgain())
  await waitFor(() => assert.equal(form().check?.kind, "refused"))
  const checks = sent(calls, "POST")
  assert.equal(checks.length, 2)
  assert.equal(headersOf(checks[1]).get("if-match"), serverTag(4))
  // New fields land the same answer again, which would check again.
  rescope(["max_retries", "cache_bytes"])
  await act(async () => undefined)
  assert.equal(sent(calls, "POST").length, 2)
  act(() => form().closeCheck())
  assert.equal(form().check, null)
  assert.equal(form().refusal?.field, "max_retries")
})

test("an edit while the check runs stops it and drops its answer", async () => {
  const { server, calls, form } = await opened()
  act(() => form().edit("max_retries", "4"))
  const answer = server.hold("POST")
  let running: Promise<void> = Promise.resolve()
  act(() => {
    running = form().startCheck()
  })
  await waitFor(() => assert.equal(sent(calls, "POST").length, 1))
  assert.equal(form().check?.kind, "checking")
  act(() => form().edit("max_retries", "5"))
  assert.ok(stopped(calls), "the edit did not stop the check")
  answer()
  await act(() => running)
  assert.equal(form().check, null)
})

test("a close while the check runs stops it and drops its answer", async () => {
  const { server, calls, form } = await opened()
  act(() => form().edit("max_retries", "4"))
  const answer = server.hold("POST")
  let running: Promise<void> = Promise.resolve()
  act(() => {
    running = form().startCheck()
  })
  await waitFor(() => assert.equal(sent(calls, "POST").length, 1))
  assert.equal(form().check?.kind, "checking")
  act(() => form().closeCheck())
  assert.ok(stopped(calls), "the close did not stop the check")
  answer()
  await act(() => running)
  assert.equal(form().check, null)
})
