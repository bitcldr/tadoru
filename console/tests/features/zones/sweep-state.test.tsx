// The state of the removal of the records at their expiry times, under the header of the page of a
// zone, rendered from `expiry` of GET /api/zones/{id}. Where a hold of the zone clock keeps the
// records, an operator and an admin get "Resume the zone clock". It asks first, then sends
// POST /api/zone-clock/resume and reads the zone again. Each assert compares a text, never an
// element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import * as session from "@/lib/session/store"

import { english, json, problem } from "../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))

// An hour before the first read of each test, so the time has come.
const PAST = Math.floor(Date.now() / 1000) - 3600

const ZONE = {
  id: "home",
  name: "home.arpa.",
  kind: "primary",
  state: "dynamic",
  enabled: true,
  serial: 7,
  served_serial: 7,
  first_serial: 1,
  record_expiry: true,
}

// The zone home.arpa. with the expiry of each read in turn, the last one for each read after it,
// and the answer of the resume.
function playServer(
  expiries: unknown[],
  resumed: () => Response = () => json({ held_before: true, resumed_at: PAST }),
) {
  let reads = 0
  return serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones/home" && request.method === "GET") {
      const expiry = expiries[Math.min(reads, expiries.length - 1)]
      reads += 1
      return json({ ...ZONE, expiry }, 200, { etag: '"7.zone"' })
    }
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" }, 200)
    if (path === "/api/zone-clock/resume" && request.method === "POST") return resumed()
    return undefined
  })
}

async function showPage(expiries: unknown[], resumed?: () => Response) {
  const { calls } = playServer(expiries, resumed)
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  await documentSettled(queryClient, "loaded")
  await screen.findByRole("heading", { level: 1, name: "home.arpa" })
  return { calls }
}

const resumeButtons = () => screen.queryAllByRole("button", { name: words("zones.sweep.resume") })

test("a zone with no expiry time shows no line", async () => {
  await showPage([{ next_at: null }])
  assert.equal(screen.queryAllByText(/^Next expiry time/).length, 0)
  assert.equal(screen.queryAllByText(/^Records past their expiry time/).length, 0)
  assert.equal(screen.queryAllByText(words("zones.sweep.due")).length, 0)
})

test("a time still to come shows the next expiry time in gray", async () => {
  await showPage([{ next_at: PAST + 7200 }])
  const line = await screen.findByText(/^Next expiry time: \d{4}-\d{2}-\d{2} \d{2}:\d{2}$/)
  assert.ok(line.classList.contains("text-muted-foreground"))
  assert.equal(resumeButtons().length, 0)
})

test("a time that has come with no reason says that the server removes the record soon", async () => {
  await showPage([{ next_at: PAST }])
  await screen.findByText(words("zones.sweep.due"))
  assert.equal(resumeButtons().length, 0)
})

for (const [blocked, key, offered] of [
  ["gate", "zones.sweep.gate", false],
  ["clock", "zones.sweep.clock", true],
  ["outage", "zones.sweep.outage", true],
] as const) {
  test(`${blocked} shows its words${offered ? " with" : " without"} the resume`, async () => {
    await showPage([{ next_at: PAST, blocked }])
    const line = await screen.findByText(words(key))
    assert.ok(line.classList.contains("text-ochre"))
    assert.equal(resumeButtons().length, offered ? 1 : 0)
  })
}

test("a zone held by its state names the state, with no resume", async () => {
  await showPage([{ next_at: PAST, blocked: "state", state: "frozen" }])
  await screen.findByText(words("zones.sweep.state.frozen"))
  assert.equal(resumeButtons().length, 0)
})

test("a removal that a rule refused shows its words and the time of the next try", async () => {
  await showPage([{ next_at: PAST, blocked: "rule", retry_at: PAST + 7200 }])
  const line = await screen.findByText(new RegExp(`^${words("zones.sweep.rule").replaceAll(".", "\\.")} `))
  assert.ok(line.classList.contains("text-crimson"))
  // The words of the rule, then the next try, in the time of the computer.
  assert.match(String(line.textContent), /The server tries again at \d{4}-\d{2}-\d{2} \d{2}:\d{2}\.$/)
})

test("a viewer sees the hold of the clock with no resume", async () => {
  playServer([{ next_at: PAST, blocked: "clock" }])
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/" })
  session.set({ identity: { id: "2", user: "vic", role: "viewer" }, csrf: "token-2" })
  await documentSettled(queryClient, "loaded")
  await screen.findByText(words("zones.sweep.clock"))
  assert.equal(resumeButtons().length, 0)
})

test("the resume asks first, sends one POST, reads the zone again, and keeps its line after the button goes", async () => {
  const user = userEvent.setup()
  const { calls } = await showPage([{ next_at: PAST, blocked: "clock" }, { next_at: null }])
  await user.click(await screen.findByRole("button", { name: words("zones.sweep.resume") }))
  const question = await screen.findByRole("alertdialog", { name: words("zones.sweep.resumeQuestion") })
  // Cancel sends nothing.
  await user.click(within(question).getByRole("button", { name: words("feedback.cancel") }))
  assert.equal(callsTo(calls, "POST", "/api/zone-clock/resume").length, 0)
  await user.click(screen.getByRole("button", { name: words("zones.sweep.resume") }))
  const asked = await screen.findByRole("alertdialog", { name: words("zones.sweep.resumeQuestion") })
  await user.click(within(asked).getByRole("button", { name: words("zones.sweep.resume") }))
  await waitFor(() => assert.equal(callsTo(calls, "POST", "/api/zone-clock/resume").length, 1))
  // The second read has no expiry time, so the line and the button go, and the answer stays.
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/zones/home").length, 2))
  await waitFor(() => assert.equal(resumeButtons().length, 0))
  const status = await screen.findByText(/^The zone clock runs from /)
  assert.equal(status.getAttribute("role"), "status")
  assert.ok(status.classList.contains("text-pine"))
  // "Read again" clears the line.
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await waitFor(() => assert.equal(screen.queryAllByText(/^The zone clock runs from /).length, 0))
})

test("a refused resume shows the words of the server in crimson, and the button stays", async () => {
  const user = userEvent.setup()
  const detail = "the wall clock reads earlier than this build"
  await showPage([{ next_at: PAST, blocked: "clock" }], () =>
    problem(409, { type: "/problems/clock-wrong", title: "The wall clock is wrong", detail }),
  )
  await user.click(await screen.findByRole("button", { name: words("zones.sweep.resume") }))
  const asked = await screen.findByRole("alertdialog", { name: words("zones.sweep.resumeQuestion") })
  await user.click(within(asked).getByRole("button", { name: words("zones.sweep.resume") }))
  const line = await screen.findByText(detail)
  assert.ok(line.classList.contains("text-crimson"))
  assert.equal(resumeButtons().length, 1)
})

test("the live region of the answer is there, empty, before the resume", async () => {
  await showPage([{ next_at: PAST, blocked: "outage" }])
  await screen.findByRole("button", { name: words("zones.sweep.resume") })
  const region = screen.getByRole("status")
  assert.equal(region.textContent, "")
})

test("after the resume the focus goes to the line of the answer, and a read that still says clock shows the answer alone", async () => {
  const user = userEvent.setup()
  // The server says clock until its next look at the zones, so the read after the resume says it too.
  const { calls } = await showPage([{ next_at: PAST, blocked: "clock" }])
  await user.click(await screen.findByRole("button", { name: words("zones.sweep.resume") }))
  const asked = await screen.findByRole("alertdialog", { name: words("zones.sweep.resumeQuestion") })
  await user.click(within(asked).getByRole("button", { name: words("zones.sweep.resume") }))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/zones/home").length, 2))
  const status = await screen.findByText(/^The zone clock runs from /)
  await waitFor(() => assert.equal(document.activeElement?.id, "zone-clock-resume-line"))
  assert.equal(status.id, "zone-clock-resume-line")
  // No second button and no line of the hold beside the answer.
  assert.equal(resumeButtons().length, 0)
  assert.equal(screen.queryAllByText(words("zones.sweep.clock")).length, 0)
  // "Read again" drops the answer, and the hold that the server still says shows with its button.
  await user.click(screen.getByRole("button", { name: words("zones.readAgain") }))
  await screen.findByText(words("zones.sweep.clock"))
  assert.equal(resumeButtons().length, 1)
})
