// The form of who can update a zone and its review, rendered: what goes to the server, where an error
// and a refusal show, and that nothing goes once another change took the rules that the user changed.
// Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { act, render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { FormDrawer } from "@/components/forms/form-drawer"
import type { UpdatesBody, UpdatesStep } from "@/features/zones/updates/updates-edit"
import { UpdatesForm } from "@/features/zones/updates/updates-form"
import type { UpdateAllowRow, UpdateRow } from "@/lib/api/zones"
import { makeQueryClient } from "@/lib/api/query-client"

import { english } from "../../../helpers.ts"
import { serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string | number> = {}) =>
  Object.entries(values).reduce(
    (text, [name, value]) => text.replaceAll(`{{${name}}}`, String(value)),
    String(english(key)),
  )
const update = (key: string, values?: Record<string, string | number>) => words(`zones.updates.${key}`, values)

const LAPTOPS: UpdateAllowRow = { from: ["10.0.0.0/8"], names: ["*.dhcp.home.arpa"], types: ["A"] }
const SIGNED: UpdateAllowRow = { key: ["admin"], names: ["www.home.arpa"], types: ["A", "TXT"] }
const PLAIN: UpdateAllowRow = { from: ["10.0.0.2"], names: ["b.home.arpa"], types: ["A"] }
const LATER = { ...PLAIN, later: ["x"] } as UpdateAllowRow
const read = (allow: UpdateAllowRow[] | null, aging: UpdateRow["aging"] = null): UpdateRow => ({ allow, aging })

const PROBLEM = { type: "/problems/invalid-configuration", title: "Invalid", status: 422, detail: "is not a network" }

// The form over the read `first`, where `step` answers each save. `again` draws it over a new read. The
// server has no dry run here, so the review shows no line about one.
function open(first: UpdateRow, step: UpdatesStep | Promise<UpdatesStep> = { kind: "aborted" }) {
  serve(() => undefined)
  const client = makeQueryClient()
  const saves: UpdatesBody[] = []
  let answer = step
  const form = (now: UpdateRow | undefined, tag: string, { frozen = false, saving = false } = {}) => (
    <QueryClientProvider client={client}>
      <FormDrawer open title="Rules" onClose={() => undefined}>
        <UpdatesForm
          id="home"
          open
          requests={{
            requestOf: (body, tag) => ({ target: "home", body, tag, key: "key-1", unknown: false }),
            isPresent: () => true,
            drop: () => undefined,
          }}
          onClose={() => undefined}
          zoneName="home.arpa."
          first={{ update: first, tag: '"7.zone"' }}
          read={now}
          tag={tag}
          frozen={frozen}
          saving={saving}
          onSave={(body) => {
            saves.push(body)
            return Promise.resolve(answer)
          }}
        />
      </FormDrawer>
    </QueryClientProvider>
  )
  const { rerender } = render(form(first, '"7.zone"'))
  const user = userEvent.setup()
  const rule = (number: number) => within(screen.getByRole("group", { name: update("rule", { number }) }))
  const button = (name: string) => screen.getByRole("button", { name })
  return {
    saves,
    answerNext: (next: UpdatesStep) => {
      answer = next
    },
    user,
    rule,
    again: (now: UpdateRow | undefined, state?: { frozen?: boolean; saving?: boolean }) =>
      rerender(form(now, '"8.zone"', state)),
    pick: (number: number, key: string) => user.click(rule(number).getByRole("radio", { name: update(key) })),
    box: (number: number, key: string) => rule(number).getByRole("textbox", { name: update(key) }),
    review: () => user.click(button(words("zones.transfers.review"))),
    save: () => user.click(button(words("settings.save"))),
    reviewOff: () => button(words("zones.transfers.review")).hasAttribute("disabled"),
    back: () => user.click(button(words("feedback.back"))),
    saveOff: () => button(words("settings.save")).hasAttribute("disabled"),
    canSave: () => screen.queryAllByRole("button", { name: words("settings.save") }).length,
    focused: () => document.activeElement?.textContent ?? "",
  }
}

test("a key added to a rule goes with UDP off, and the review shows each rule with its word", async () => {
  const form = open(read([LAPTOPS, SIGNED]))
  await form.pick(1, "sender.both")
  await form.user.type(form.box(1, "keys"), "laptop")
  await form.review()
  assert.deepEqual(
    screen.getAllByRole("heading", { level: 3 }).map((title) => title.parentElement?.textContent),
    [`Rule 1${update("word.changed")}`, `Rule 2${update("word.same")}`],
  )
  assert.equal(screen.getAllByText(update("note.comments")).length, 1)
  await form.save()
  assert.deepEqual(form.saves, [{ "update.allow": [{ ...LAPTOPS, key: ["laptop"], udp: false }, SIGNED] }])
})

test("a rule that asks for no key any more says that UDP is off and that the address alone is enough", async () => {
  const form = open(read([{ ...SIGNED, from: ["10.0.0.1"] }]))
  await form.pick(1, "sender.networks")
  assert.equal(form.rule(1).getByRole("status").textContent, update("udpLost"))
  assert.equal(form.rule(1).getByRole("switch").getAttribute("aria-checked"), "false")
  await form.review()
  assert.equal(screen.getAllByText(update("warn.unsigned")).length, 1)
  assert.equal(screen.queryAllByText(update("warn.forged")).length, 0)
})

test("a new rule has no choice made, stops at its first error, and sends nothing", async () => {
  const form = open(read([LAPTOPS]))
  await form.user.click(screen.getByRole("button", { name: update("addRule") }))
  assert.equal(form.focused(), "Rule 2")
  assert.deepEqual(
    form
      .rule(2)
      .getAllByRole("radio")
      .map((radio) => radio.getAttribute("aria-checked")),
    ["false", "false", "false", "false", "false"],
  )
  await form.review()
  assert.equal(form.focused(), update("error.sender"))
  await form.pick(2, "sender.networks")
  await form.review()
  assert.equal(document.activeElement === form.box(2, "networks"), true)
  assert.equal(form.rule(2).getAllByText(update("error.types")).length, 1)
  assert.equal(form.canSave(), 0)
  assert.equal(form.saves.length, 0)
})

test("a rule with a part that the console does not know has no fields, and the user can remove it", async () => {
  const form = open(read([LATER, LAPTOPS]))
  assert.equal(form.rule(1).queryAllByRole("textbox").length, 0)
  assert.equal(form.rule(1).getAllByText(update("wholeRule")).length, 1)
  assert.equal(form.rule(1).getAllByText(update("more")).length, 1)
  await form.user.type(form.box(2, "names"), "{Enter}c.home.arpa")
  await form.user.click(form.rule(1).getByRole("button", { name: update("removeRule") }))
  await form.review()
  assert.deepEqual(
    screen.getAllByRole("heading", { level: 3 }).map((title) => title.parentElement?.textContent),
    [`Rule 1${update("word.removed")}`, `Rule 1, was rule 2${update("word.changed")}`],
  )
  await form.save()
  assert.deepEqual(form.saves, [{ "update.allow": [{ ...LAPTOPS, names: ["*.dhcp.home.arpa", "c.home.arpa"] }] }])
})

test("a refusal shows at the rule of the sent list, also after a removal", async () => {
  const setting = "update.allow[1].from"
  const form = open(read([SIGNED, LAPTOPS, PLAIN]), { kind: "form", problem: { ...PROBLEM, setting }, setting })
  await form.user.click(form.rule(1).getByRole("button", { name: update("removeRule") }))
  await form.review()
  await form.save()
  // The old rule 3 is the second rule of the list and of the form.
  assert.equal((form.box(2, "networks") as HTMLTextAreaElement).value, "10.0.0.2")
  assert.equal(form.rule(2).getAllByText(PROBLEM.detail).length, 1)
  assert.equal(form.rule(1).queryAllByText(PROBLEM.detail).length, 0)
  assert.equal(document.activeElement === form.box(2, "networks"), true)
})

test("a new read with other rules takes the review away, and only the current rules open it again", async () => {
  const form = open(read([LAPTOPS, SIGNED]))
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  await form.review()
  assert.equal(form.canSave(), 1)
  form.again(read([LAPTOPS]))
  assert.equal(form.canSave(), 0)
  assert.equal(form.reviewOff(), true)
  assert.equal(screen.getAllByText(update("moved")).length, 1)
  assert.equal((form.box(1, "names") as HTMLTextAreaElement).value, "*.dhcp.home.arpa\nc.home.arpa")
  await form.user.click(screen.getByRole("button", { name: update("startAgain") }))
  assert.equal(screen.queryAllByText(update("moved")).length, 0)
  assert.equal((form.box(1, "names") as HTMLTextAreaElement).value, "*.dhcp.home.arpa")
  assert.equal(screen.queryAllByRole("group", { name: "Rule 2" }).length, 0)
  assert.equal(form.saves.length, 0)
})

test("a new read that has no rules at all also takes the review away, with no way on", async () => {
  const form = open(read([LAPTOPS]))
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  await form.review()
  form.again(undefined)
  assert.equal(form.canSave(), 0)
  assert.equal(form.reviewOff(), true)
  assert.equal(screen.getAllByText(update("noEdit")).length, 1)
  assert.equal(screen.queryAllByRole("button", { name: update("startAgain") }).length, 0)
})

test("a new read with the same rules keeps the change, and one of an unchanged part moves it", async () => {
  const form = open(read([LAPTOPS]))
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  form.again(read([LAPTOPS], { no_refresh_interval: "36h", refresh_interval: null }))
  assert.equal(form.reviewOff(), false)
  assert.equal(screen.getByRole("switch", { name: update("agingField") }).getAttribute("aria-checked"), "true")
  await form.review()
  await form.save()
  assert.deepEqual(form.saves, [{ "update.allow": [{ ...LAPTOPS, names: ["*.dhcp.home.arpa", "c.home.arpa"] }] }])
})

test("after an outcome that is not known, the same body goes again, also over a new read", async () => {
  const form = open(read([LAPTOPS, SIGNED]), { kind: "unknown", problem: { ...PROBLEM, status: 0 } })
  await form.user.click(form.rule(2).getByRole("button", { name: update("removeRule") }))
  await form.review()
  await form.save()
  assert.equal(form.focused(), words("zones.edit.unknown"))
  // The save landed, or another change came. The first body goes, under the tag and the key of the hook.
  form.again(read([PLAIN]))
  assert.equal(form.canSave(), 1)
  await form.save()
  assert.deepEqual(form.saves, [{ "update.allow": [LAPTOPS] }, { "update.allow": [LAPTOPS] }])
  // An edit makes it a new change, which the other rules stop.
  await form.user.click(screen.getByRole("button", { name: words("feedback.back") }))
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  assert.equal(form.reviewOff(), true)
})

test("aging needs one time at least, and it goes alone with the time that the user wrote", async () => {
  const form = open(read([LAPTOPS]))
  await form.user.click(screen.getByRole("switch", { name: update("agingField") }))
  const time = (key: string) => screen.getByRole("textbox", { name: update(key) })
  await form.user.clear(time("noRefresh"))
  await form.user.clear(time("refresh"))
  await form.review()
  assert.equal(document.activeElement === time("noRefresh"), true)
  assert.equal(screen.getAllByText(update("error.agingEmpty")).length, 1)
  await form.user.type(time("refresh"), "36h")
  await form.review()
  assert.equal(screen.queryAllByText(update("note.comments")).length, 0)
  await form.save()
  assert.deepEqual(form.saves, [{ "update.aging.refresh_interval": "36h" }])
})

test("a look at another sender leaves the rule as it was, so there is nothing to review", async () => {
  const form = open(read([SIGNED]))
  await form.pick(1, "sender.networks")
  assert.equal(form.rule(1).getByRole("status").textContent, update("udpLost"))
  await form.pick(1, "sender.keys")
  assert.equal(form.rule(1).queryAllByRole("status").length, 0)
  assert.equal(form.rule(1).getByRole("switch").getAttribute("aria-checked"), "true")
  assert.equal(form.reviewOff(), true)
})

test("the review names each value that is new in a changed rule, one item for each", async () => {
  const form = open(read([LAPTOPS]))
  await form.user.type(form.box(1, "names"), "{Enter}a, c.home.arpa")
  await form.user.type(form.box(1, "networks"), "{Enter}192.0.2.0/24")
  await form.review()
  const list = screen.getByText(update("added.title")).nextElementSibling
  assert.deepEqual(
    [...(list?.children ?? [])].map((item) => item.textContent),
    ["Network 192.0.2.0/24", "Name a, c.home.arpa"],
  )
  const names = screen.getAllByText(update("names")).at(-1)?.closest("dt")?.nextElementSibling
  assert.deepEqual(
    [...(names?.querySelectorAll("li") ?? [])].map((item) => item.textContent),
    ["*.dhcp.home.arpa", "a, c.home.arpa"],
  )
})

test("a new read that takes the last rule from new aging takes the review back to its error", async () => {
  const form = open(read([LAPTOPS]))
  await form.user.click(screen.getByRole("switch", { name: update("agingField") }))
  await form.review()
  assert.equal(form.saveOff(), false)
  form.again(read(null))
  assert.equal(form.canSave(), 0)
  assert.equal(form.focused(), update("error.agingNoRule"))
  assert.equal(form.saves.length, 0)
})

test("a zone that another change froze takes no save and no review until it thaws", async () => {
  const form = open(read([LAPTOPS]))
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  await form.review()
  form.again(read([LAPTOPS]), { frozen: true })
  assert.equal(form.saveOff(), true)
  assert.equal(form.focused(), words("zones.thawFirst"))
  await form.back()
  assert.equal(form.reviewOff(), true)
  assert.equal(screen.getAllByText(words("zones.thawFirst")).length, 1)
  form.again(read([LAPTOPS]))
  assert.equal(screen.queryAllByText(words("zones.thawFirst")).length, 0)
  await form.review()
  assert.equal(form.saveOff(), false)
})

test("the words of a refusal above the form go with the next review", async () => {
  const form = open(read([LAPTOPS]), { kind: "form", problem: { ...PROBLEM, status: 429 }, setting: undefined })
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  await form.review()
  await form.save()
  assert.equal(form.focused().includes(PROBLEM.detail), true)
  await form.review()
  await form.back()
  assert.equal(screen.queryAllByText(PROBLEM.detail).length, 0)
})

test("after an unknown outcome, the form says so, and it never blames another person for the change", async () => {
  const form = open(read([LAPTOPS]), { kind: "unknown", problem: { ...PROBLEM, status: 0 } })
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  await form.review()
  await form.save()
  form.again(read(form.saves[0]?.["update.allow"] ?? null))
  await form.back()
  assert.equal(screen.getAllByText(words("zones.edit.unknownShort")).length, 1)
  await form.user.type(form.box(1, "names"), "{Enter}d.home.arpa")
  assert.equal(screen.getAllByText(update("movedUnsure")).length, 1)
  assert.equal(screen.queryAllByText(update("moved")).length, 0)
  await form.user.click(screen.getByRole("button", { name: update("startAgain") }))
  assert.equal((form.box(1, "names") as HTMLTextAreaElement).value, "*.dhcp.home.arpa\nc.home.arpa")
  // From here on, the outcome of that save is no longer open.
  await form.user.type(form.box(1, "names"), "{Enter}d.home.arpa")
  form.again(read([PLAIN]))
  assert.equal(screen.getAllByText(update("moved")).length, 1)
})

test("a read that arrives during a save waits for its answer, and an unknown outcome shows in the review", async () => {
  const answer = Promise.withResolvers<UpdatesStep>()
  const form = open(read([LAPTOPS]), answer.promise)
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  await form.review()
  await form.save()
  form.again(read([PLAIN]), { saving: true })
  assert.equal(screen.queryAllByText(update("moved")).length, 0)
  // The hook ends the save before the form gets its answer.
  form.again(read([PLAIN]))
  await act(async () => {
    answer.resolve({ kind: "unknown", problem: { ...PROBLEM, status: 0 } })
    await answer.promise
  })
  assert.equal(form.focused(), words("zones.edit.unknown"))
  assert.equal(form.canSave(), 1)
  assert.equal(screen.queryAllByText(update("moved")).length, 0)
})

test("a 409 of a later change says nothing of an earlier unknown outcome, so the line still names both", async () => {
  const form = open(read([LAPTOPS]), { kind: "unknown", problem: { ...PROBLEM, status: 0 } })
  await form.user.type(form.box(1, "names"), "{Enter}c.home.arpa")
  await form.review()
  await form.save()
  await form.back()
  await form.user.type(form.box(1, "names"), "{Enter}d.home.arpa")
  form.answerNext({ kind: "moved", revision: 8 })
  await form.review()
  await form.save()
  form.again(read(form.saves[0]?.["update.allow"] ?? null))
  assert.equal(screen.getAllByText(update("movedUnsure")).length, 1)
})
