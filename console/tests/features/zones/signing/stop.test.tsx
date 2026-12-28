// "Stop signing" on the page of a zone: who gets it, when it can send, what it sends, and what each answer of the
// server does. Each assert compares a text, a count or a boolean, never an element.
import assert from "node:assert/strict"

import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import userEvent, { type UserEvent } from "@testing-library/user-event"
import { toast } from "sonner"
import { afterEach, beforeEach, test, vi } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import type { Rights, Role } from "@/lib/session/store"

import { json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../../render-page.tsx"

const ZONE_PATH = "/api/zones/home"
const PATH = "/api/zones/home/signing"
const ZONE = {
  id: "home",
  name: "home.example.",
  kind: "primary",
  state: "static",
  enabled: true,
  serial: 7,
  can_sign: true,
  ns_ttl: { set: null, in_force: 3600 },
}
const DAY = 86_400
const SIGNED = {
  zone: "home",
  name: "home.example.",
  state: "signed",
  keys: [{ tag: 60485, algorithm: "ed25519", role: "csk", state: "active", dnskey: "257 3 15 AA" }],
  ds: [],
  warnings: [],
  serial: 9,
  source_serial: 7,
  signatures_end: 4_000_000_000,
  parent_kind: "public",
}
const waits = (reason: string, proved = 7, needed = 7) => ({
  ...SIGNED,
  stop_wait: { reason, proved_seconds: proved * DAY, needed_seconds: needed * DAY },
})
const OVER = waits("over")
const STOPPED = { ...SIGNED, state: "not_signed", keys: [], serial: undefined, signatures_end: undefined }
const APPLIED = { revision: 8, command: "c", warnings: [] }
// A read of the signing that fails.
const FAILS = {}
const EARLY = {
  type: "/problems/invalid-configuration",
  title: "The configuration would not be valid",
  detail: "The last look is more than 1 hour old. <b id=evil>Send it again</b>",
  setting: "signing",
}

const sections = (level: "view" | "modify"): Rights => ({
  admin: false,
  sections: [{ section: "zones", level }],
  zones: [],
})
type Account = { role?: Role; rights?: Rights }
const ADMIN: Account = { role: "admin" }

// Each send takes the next answer, and the last one stays. `reads` gives the signing of each read. Each read of
// the zone has a tag of its own.
function open(
  answers: readonly (() => Response)[],
  { reads = [OVER], account = ADMIN, zone = {} }: { reads?: readonly object[]; account?: Account; zone?: object } = {},
) {
  let sent = 0
  let read = 0
  let tag = 7
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === ZONE_PATH && request.method === "PATCH") return answers[Math.min(sent++, answers.length - 1)]?.()
    if (path === ZONE_PATH) return json({ ...ZONE, ...zone }, 200, { etag: `"${tag++}.zone"` })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === PATH && request.method === "GET") {
      const answer = reads[Math.min(read++, reads.length - 1)]
      return answer === FAILS
        ? problem(500, { type: "/problems/signing-unread", title: "The read broke" })
        : json(answer)
    }
    return undefined
  })
  const page = renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=signing", ...account })
  const sends = () => callsTo(calls, "PATCH", ZONE_PATH)
  const header = (name: string) => sends().map(({ init }) => new Headers(init?.headers).get(name))
  return {
    ...page,
    sends,
    bodies: () => sends().map(({ init }) => JSON.parse(String(init?.body)) as unknown),
    keys: () => header("idempotency-key"),
    tags: () => header("if-match"),
    gets: () => callsTo(calls, "GET", PATH).length,
  }
}
const saved = () => json(APPLIED)
const refuses = (status: number, words: { type: string; title?: string; detail?: string; setting?: string }) => () =>
  problem(status, { title: "The title", ...words })

const STOP = { name: "Stop signing" }
const panel = async () => within(await screen.findByRole("tabpanel", { name: "Signing" }))
const drawer = () => within(screen.getByRole("dialog", STOP))
const drawers = () => screen.queryAllByRole("dialog", STOP).length
const send = () => drawer().getByRole("button", STOP) as HTMLButtonElement
const sendButtons = () => drawer().queryAllByRole("button", STOP).length
const boxes = () => drawer().queryAllByRole("checkbox").length
const box = () => drawer().getByRole("checkbox", { name: /^The parent zone has no DS record of this zone now/ })
const again = () => drawer().getByRole("button", { name: "Read again" })
const isOn = () => box().getAttribute("aria-checked")
async function openForm(user: UserEvent) {
  await user.click(await (await panel()).findByRole("button", STOP))
  await screen.findByRole("dialog", STOP)
}
// Selects the box and sends.
async function stop(user: UserEvent) {
  await waitFor(() => assert.equal(box().getAttribute("aria-disabled") === "true", false))
  await user.click(box())
  await user.click(send())
}
const says = async (text: string | RegExp) => (await drawer().findAllByText(text)).length
const says0 = (text: string | RegExp) => drawer().queryAllByText(text).length

// How often the tab behind the open drawer says this.
const behind = (text: string) =>
  within(document.querySelector("[role=tabpanel]:not([hidden])") as HTMLElement).queryAllByText(text).length

const toasts: string[] = []
beforeEach(() => {
  toasts.length = 0
  for (const kind of ["success", "info", "warning", "error"] as const) {
    vi.spyOn(toast, kind).mockImplementation((message) => {
      toasts.push(`${kind}: ${String(message)}`)
      return 0
    })
  }
})
afterEach(() => vi.restoreAllMocks())

const zoneOnly = (level: "view" | "modify"): Rights => ({
  admin: false,
  sections: [],
  zones: [{ zone: "home.example.", level }],
})
const RIGHTS: readonly [string, Account, boolean][] = [
  ["view on zones", { role: "limited", rights: sections("view") }, false],
  ["view on this zone", { role: "limited", rights: zoneOnly("view") }, false],
  ["modify on this zone", { role: "limited", rights: zoneOnly("modify") }, false],
  ["modify on zones", { role: "limited", rights: sections("modify") }, true],
  ["operator", { role: "operator" }, true],
  ["administrator", ADMIN, true],
]
for (const [name, account, can] of RIGHTS) {
  test(`an account with ${name} ${can ? "gets" : "does not get"} Stop signing`, async () => {
    open([], { account })
    const tab = await panel()
    await tab.findByRole("heading", { name: "Signed" })
    assert.equal(tab.queryAllByRole("button", STOP).length, can ? 1 : 0)
  })
}

test("only a signed zone has Stop signing", async () => {
  for (const state of ["held", "stopped", "waits", "key_ready"]) {
    const page = open([], { reads: [{ ...OVER, state }] })
    const tab = await panel()
    await tab.findByRole("table", { name: "Keys" })
    assert.equal(tab.queryAllByRole("button", STOP).length, 0, state)
    page.unmount()
  }
})

test("only the words of a whole wait give the box and the red button", async () => {
  const user = userEvent.setup()
  const words = ["not_seen", "running", "standing", "parent_routed", "seen_again", "clock"]
  const others = ["facts_unknown", "local_use", "frozen", "moon"]
  for (const reason of [...words, ...others, null]) {
    const page = open([saved], { reads: [reason === null ? SIGNED : waits(reason)] })
    await openForm(user)
    assert.deepEqual([boxes(), sendButtons()], [0, 0], String(reason))
    fireEvent.submit(document.querySelector("[role=dialog] form") as HTMLFormElement)
    assert.equal(page.sends().length, 0)
    page.unmount()
  }
  for (const reason of ["over", "old_look", "not_last"]) {
    const page = open([saved], { reads: [waits(reason)] })
    await openForm(user)
    assert.deepEqual([boxes(), sendButtons(), send().disabled], [1, 1, true], reason)
    page.unmount()
  }
})

test("a stop after a last look that is too old asks the server for a look, and a later one ends the signing", async () => {
  const user = userEvent.setup()
  for (const reason of ["old_look", "not_last"]) {
    toasts.length = 0
    const page = open([refuses(422, EARLY), saved], { reads: [waits(reason), waits(reason), OVER, STOPPED] })
    await openForm(user)
    assert.equal(await says(/If the server refuses, it looks again now, so try once more in about 10 minutes\.$/), 1)
    await stop(user)
    assert.match((await drawer().findByRole("alert")).textContent ?? "", /The last look is more than 1 hour old/)
    await waitFor(() => assert.equal(page.gets(), 2))
    assert.deepEqual(toasts, [])
    assert.equal(behind("Signed"), 1)
    await waitFor(() => assert.equal((again() as HTMLButtonElement).disabled, false))
    await user.click(again())
    assert.equal(await says("The wait is over."), 1)
    await stop(user)
    await waitFor(() => assert.equal(drawers(), 0))
    assert.deepEqual(toasts, ["success: Stopped the signing of home.example"])
    assert.equal(page.keys()[0] === page.keys()[1], false)
    page.unmount()
  }
})

test("after a read that failed, the box and the red button are off until a read works", async () => {
  const user = userEvent.setup()
  const page = open([saved], { reads: [OVER, FAILS, OVER] })
  await openForm(user)
  await user.click(box())
  assert.equal(send().disabled, false)
  await user.click(again())
  await drawer().findByText("The read broke")
  await waitFor(() => assert.equal((again() as HTMLButtonElement).disabled, false))
  assert.equal(send().disabled, true)
  assert.equal(box().getAttribute("aria-disabled"), "true")
  fireEvent.submit(send().form as HTMLFormElement)
  assert.equal(page.sends().length, 0)
  await user.click(again())
  await waitFor(() => assert.equal(drawer().queryAllByText("The read broke").length, 0))
  await stop(user)
  await waitFor(() => assert.equal(page.sends().length, 1))
})

test("the red button is off without the box, and the steps stand in their order", async () => {
  const user = userEvent.setup()
  const page = open([saved], { reads: [waits("over", 10, 10)] })
  await openForm(user)
  assert.equal(send().disabled, true)
  fireEvent.submit(send().form as HTMLFormElement)
  assert.equal(page.sends().length, 0)
  const steps = drawer()
    .getAllByRole("listitem")
    .map((item) => item.textContent ?? "")
  assert.equal(steps.length, 3)
  assert.match(steps[0] ?? "", /^Delete the DS record of this zone at the parent zone\./)
  assert.match(steps[1] ?? "", /^Wait\..*The wait is at 10 of 10 days\.The wait is over\./)
  assert.match(steps[2] ?? "", /^This stops the signing at once\..*The parent zone has no DS record of this zone now/)
  await user.click(box())
  assert.equal(send().disabled, false)
  await user.click(box())
  assert.equal(send().disabled, true)
})

test("a stop sends the one setting with the tag of the zone, says it after the answer, and reads the tab again", async () => {
  const user = userEvent.setup()
  const page = open([saved], { reads: [OVER, STOPPED] })
  await openForm(user)
  await stop(user)
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(page.bodies(), [{ "signing.enabled": false }])
  assert.deepEqual(page.tags(), ['"7.zone"'])
  assert.deepEqual(toasts, ["success: Stopped the signing of home.example"])
  assert.equal((await (await panel()).findAllByText("This zone is not signed")).length, 1)
})

test("while a stop runs, nothing says that the zone is not signed, and no second send goes", async () => {
  const user = userEvent.setup()
  let answer: (response: Response) => void = () => undefined
  const slow = () => new Promise<Response>((done) => (answer = done)) as unknown as Response
  const page = open([slow], { reads: [OVER, STOPPED] })
  await openForm(user)
  await stop(user)
  const sending = await drawer().findByRole("button", { name: "Stopping" })
  assert.equal((sending as HTMLButtonElement).disabled, true)
  fireEvent.submit((sending as HTMLButtonElement).form as HTMLFormElement)
  assert.equal(page.sends().length, 1)
  assert.deepEqual([behind("This zone is not signed"), behind("Signed")], [0, 1])
  assert.deepEqual(toasts, [])
  answer(saved())
  await waitFor(() => assert.equal(drawers(), 0))
})

test("a refusal after over keeps the drawer, shows the words of the server, and the zone stays signed", async () => {
  const user = userEvent.setup()
  const page = open([refuses(422, EARLY), saved], { reads: [OVER, OVER, STOPPED] })
  await openForm(user)
  await stop(user)
  const alert = await drawer().findByRole("alert")
  assert.match(alert.textContent ?? "", /The last look is more than 1 hour old\. <b id=evil>Send it again<\/b>/)
  assert.equal(document.querySelectorAll("#evil").length, 0)
  await waitFor(() => assert.equal(document.activeElement === drawer().getByRole("alert"), true))
  await waitFor(() => assert.equal(page.gets(), 2))
  assert.deepEqual(toasts, [])
  assert.equal(behind("Signed"), 1)
  // The box is off, and each try has a key of its own, because the server keeps a refusal for its key.
  assert.equal(isOn(), "false")
  assert.equal(send().disabled, true)
  await stop(user)
  await waitFor(() => assert.equal(drawers(), 0))
  assert.equal(page.keys().length, 2)
  assert.equal(page.keys()[0] === page.keys()[1], false)
  assert.deepEqual(page.tags(), ['"7.zone"', '"8.zone"'])
})

test("where the read after a refusal takes the word over back, the last step goes and the words stay", async () => {
  const user = userEvent.setup()
  open([refuses(422, EARLY)], { reads: [OVER, waits("seen_again", 0)] })
  await openForm(user)
  await stop(user)
  assert.equal(await says(/^The server saw a DS record again/), 1)
  assert.deepEqual([boxes(), sendButtons()], [0, 0])
  assert.equal(drawer().getAllByRole("alert").length, 1)
})

test("the box is off after a refusal, also where the read after it fails", async () => {
  const user = userEvent.setup()
  open([refuses(422, EARLY)], { reads: [OVER, FAILS] })
  await openForm(user)
  await stop(user)
  await drawer().findByText("The read broke")
  assert.equal(isOn(), "false")
  assert.equal(send().disabled, true)
})

test("the box is off at each opening and after each new read", async () => {
  const user = userEvent.setup()
  const page = open([saved])
  await openForm(user)
  assert.equal(isOn(), "false")
  await user.click(box())
  assert.equal(isOn(), "true")
  await user.click(drawer().getByRole("button", { name: "Read again" }))
  await waitFor(() => assert.equal(page.gets(), 2))
  await waitFor(() => assert.equal(isOn(), "false"))
  await user.click(box())
  assert.equal(isOn(), "true")
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await waitFor(() => assert.equal(drawers(), 0))
  await openForm(user)
  assert.equal(isOn(), "false")
  assert.equal(page.sends().length, 0)
})

test("another change that came first stops nothing and says so", async () => {
  const user = userEvent.setup()
  open([refuses(409, { type: "/problems/stale-revision" })])
  await openForm(user)
  await stop(user)
  assert.equal(await says(/^Another change of the server came first, so the signing did not stop\./), 1)
  assert.deepEqual(toasts, [])
})

test("an unknown outcome says so, and the next try sends the same request", async () => {
  const user = userEvent.setup()
  const page = open([refuses(409, { type: "/problems/unfinished" }), saved], { reads: [OVER, OVER, STOPPED] })
  await openForm(user)
  await stop(user)
  assert.equal(await says(/^It is not known yet if the signing stopped\./), 1)
  assert.deepEqual(toasts, [])
  await waitFor(() => assert.equal(page.gets(), 2))
  await stop(user)
  await waitFor(() => assert.equal(drawers(), 0))
  assert.equal(page.keys()[0] === page.keys()[1], true)
  assert.deepEqual(page.tags(), ['"7.zone"', '"7.zone"'])
})

test("a read that shows another state takes the steps away", async () => {
  const user = userEvent.setup()
  open([refuses(500, { type: "/problems/storage" })], { reads: [OVER, STOPPED] })
  await openForm(user)
  await stop(user)
  assert.equal(await says(/^The state of the signing changed, so there is nothing to stop here now\./), 1)
  assert.deepEqual([boxes(), sendButtons()], [0, 0])
  assert.deepEqual(toasts, [])
})

test("a zone whose parent the server cannot see has the steps of a person, the way of an administrator, and no box", async () => {
  const user = userEvent.setup()
  for (const [parent_kind, first] of [
    ["routed", /^Delete the DS record of this zone at the parent zone\./],
    ["local_use", /^Remove the trust anchor of this zone from each resolver\./],
  ] as const) {
    for (const account of [ADMIN, { role: "operator" } as const]) {
      const page = open([], { reads: [{ ...OVER, parent_kind }], account })
      await openForm(user)
      assert.equal(await says(first), 1)
      assert.equal(await says(/^Only then, an administrator uses "Stop now"/), 1)
      assert.equal(says0(/^From the moment|wait 7 days yourself/), parent_kind === "routed" ? 1 : 0)
      assert.deepEqual([boxes(), sendButtons()], [0, 0])
      page.unmount()
    }
  }
})
