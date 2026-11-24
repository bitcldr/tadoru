// The records that the page of a zone shows as lines, each part with its label: the new records,
// the sets to replace and the new TTLs of features/zones/new-records.tsx, the review of
// records-review.tsx, and the line of "Add a record" in record-dialog.tsx. Each line is
// LabeledRecord, so its TTL and its type open their tips. The description of TTL shows only in
// the popup of a tip, never as text of its own. The title of a refusal under a change has the
// weight 600 only while the words of the server show under it. Rendered; each assert compares a
// text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { NewRecords, NewTtls, ReplacedSets } from "@/features/zones/records/new-records"
import { RecordDialog } from "@/features/zones/records/record-dialog"
import { type RecordNote, RecordsReview } from "@/features/zones/records/records-review"
import type { ReviewRow } from "@/features/zones/records/review-rows"
import i18n from "@/i18n"
import type { Problem } from "@/lib/api/problem"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})
const TTL_INFO = words("zones.ttlInfo")
const nothing = () => undefined

// The text of the line that holds the label Name: the line of LabeledRecord.
const linesIn = (box: HTMLElement) =>
  within(box)
    .getAllByText(words("recordLine.owner"))
    .map((label) => label.parentElement?.parentElement?.textContent)

// The description of TTL is not text of the page while no tip is open.
const noTtlInfo = () => assert.equal(document.body.textContent?.includes(TTL_INFO), false, "the TTL info shows")

// Opens the first tip of TTL in the box and gives the words of its popup.
async function ttlTipIn(box: HTMLElement): Promise<string> {
  await userEvent.setup().click(within(box).getAllByRole("button", { name: words("recordLine.ttl") })[0] as HTMLElement)
  const popup = await screen.findByRole("dialog", { name: words("recordLine.ttl") })
  return String(document.getElementById(popup.getAttribute("aria-describedby") ?? "")?.textContent)
}

test("each new record is a line with a label on each part, and its TTL opens the description of TTL", async () => {
  render(
    <NewRecords
      edits={[{ kind: "add", line: "nas.home.arpa. 600 IN A 192.0.2.9" }]}
      conflicts={new Set()}
      onUndo={nothing}
    />,
  )
  const section = screen.getByRole("region", { name: words("zones.edit.newTitle") })
  assert.deepEqual(linesIn(section), ["Name nas.home.arpa.TTL 600Type AData 192.0.2.9"])
  noTtlInfo()
  assert.equal(await ttlTipIn(section), TTL_INFO)
})

test("each set to replace and each new TTL is a line with the labels of its name, its TTL and its type", () => {
  const set = { owner: "www.home.arpa.", type: "A" }
  render(
    <>
      <ReplacedSets replaces={[set]} apex="home.arpa." onUndo={nothing} />
      <NewTtls ttls={[{ ...set, ttl: 900 }]} empty={new Set()} apex="home.arpa." onUndo={nothing} />
    </>,
  )
  const replaced = screen.getByRole("region", { name: words("zones.replaceSet.listTitle") })
  assert.deepEqual(linesIn(replaced), ["Name wwwType A"])
  const ttls = screen.getByRole("region", { name: words("zones.edit.newTtlsTitle") })
  // The new TTL is a number with its label, as a TTL of the review is.
  assert.deepEqual(linesIn(ttls), ["Name wwwTTL 900Type A"])
  assert.equal(within(ttls).getAllByRole("button", { name: words("recordLine.ttl") }).length, 1)
  noTtlInfo()
})

const ROWS: ReviewRow[] = [
  {
    id: "a",
    verb: "zones.edit.reviewAdd",
    record: { owner: "nas", ttl: "600", type: "A", data: "192.0.2.9" },
    data: null,
    ttl: null,
  },
  {
    id: "r",
    verb: "zones.replaceSet.reviewVerb",
    record: { owner: "www", ttl: "", type: "A", data: "" },
    data: null,
    ttl: null,
    replace: { leaves: [{ owner: "www", ttl: "300", type: "A", data: "192.0.2.1" }], note: null, more: false },
  },
]

const NOTE: RecordNote = {
  text: words("zones.edit.emptySetLead"),
  record: { owner: "mail", ttl: "", type: "MX", data: "" },
  after: words("zones.edit.emptySetUndo"),
}

function Review({ problem = null, edit = null }: { problem?: Problem | null; edit?: string | null }) {
  return (
    <RecordsReview
      open
      onOpenChange={nothing}
      name="home.arpa."
      help="zones.edit.reviewHelp"
      rows={ROWS}
      block={null}
      saving={false}
      shown={{ problem, edit }}
      unknown={false}
      dropped={[
        { text: words("zones.edit.droppedOff"), record: { owner: "old", ttl: "300", type: "A", data: "192.0.2.7" } },
      ]}
      empty={[NOTE]}
      onSave={nothing}
    />
  )
}

const review = () => screen.getByRole("dialog", { name: words("zones.edit.reviewTitle", { name: "home.arpa." }) })

test("each change of the review is its verb and then its record in labeled parts", async () => {
  render(<Review />)
  const rows = within(review()).getAllByRole("listitem")
  const lineOf = (row: HTMLElement | undefined) => row?.firstElementChild?.textContent
  assert.equal(lineOf(rows[0]), `${words("zones.edit.reviewAdd")}Name nasTTL 600Type AData 192.0.2.9`)
  assert.equal(lineOf(rows[1]), `${words("zones.replaceSet.reviewVerb")}Name wwwType A`)
  noTtlInfo()
  assert.equal(await ttlTipIn(rows[0] as HTMLElement), TTL_INFO)
})

test("the review names the records that a replace removes under These records leave, each in labeled parts", () => {
  render(<Review />)
  const leave = within(review()).getByText(words("zones.replaceSet.leave"))
  const list = leave.nextElementSibling as HTMLElement
  assert.deepEqual(
    within(list)
      .getAllByRole("listitem")
      .map((item) => item.textContent),
    ["Name wwwTTL 300Type AData 192.0.2.1"],
  )
})

test("a line about a record shows its words, then the record in labeled parts, then what to do", () => {
  render(<Review />)
  const partsOf = (text: string) => {
    const box = within(review()).getByText(text).parentElement
    return [...(box?.children ?? [])].map((part) => part.textContent)
  }
  assert.deepEqual(partsOf(words("zones.edit.droppedOff")), [
    words("zones.edit.droppedOff"),
    "Name oldTTL 300Type AData 192.0.2.7",
  ])
  // The lead of an empty set ends with ":" before the record, and its instruction comes after it.
  assert.deepEqual(partsOf(words("zones.edit.emptySetLead")), [
    words("zones.edit.emptySetLead"),
    "Name mailType MX",
    words("zones.edit.emptySetUndo"),
  ])
  assert.equal(words("zones.edit.emptySetLead").endsWith(":"), true)
})

// The refusal of the server under the change that it names, by the title and the detail.
const refusal = (title: string, detail?: string): Problem => ({
  type: "/problems/invalid",
  title,
  status: 400,
  ...(detail === undefined ? {} : { detail }),
})

for (const [name, problem, shown] of [
  ["a detail of its own", refusal("Invalid record", "The address is not IPv4."), "The address is not IPv4."],
  ["its title again as its detail", refusal("Invalid record", "invalid record"), null],
  ["no detail", refusal("Invalid record"), null],
] as const) {
  test(`the title of a refusal under a change with ${name} has the weight 600 only while a detail shows`, () => {
    render(<Review problem={problem} edit="a" />)
    const alert = within(within(review()).getAllByRole("listitem")[0] as HTMLElement).getByRole("alert")
    const [title, ...rest] = [...alert.children]
    assert.equal(title?.textContent, "Invalid record")
    assert.equal(title?.classList.contains("font-semibold"), shown !== null)
    assert.deepEqual(
      rest.map((part) => part.textContent),
      shown === null ? [] : [shown],
    )
  })
}

test("Add a record shows the line of the record that it makes, with a label on each part", async () => {
  const user = userEvent.setup()
  render(
    <RecordDialog
      mode={{ kind: "add" }}
      apex="home.arpa."
      onClose={nothing}
      onChange={nothing}
      onRowEdit={nothing}
      onRowNotes={nothing}
      ttlOf={() => undefined}
      replaces={() => false}
      recordExpiry={false}
    />,
  )
  const drawer = await screen.findByRole("dialog", { name: words("zones.form.addTitle") })
  assert.equal(within(drawer).queryByText(words("zones.fields.line")) === null, true)
  await user.type(within(drawer).getByRole("textbox", { name: words("zones.owner") }), "nas")
  await user.type(within(drawer).getByRole("textbox", { name: words("zones.ttl") }), "600")
  await user.type(within(drawer).getByRole("textbox", { name: words("zones.fields.ipv4") }), "192.0.2.9")
  const label = within(drawer).getByText(words("zones.fields.line"))
  assert.equal(label.nextElementSibling?.textContent, "Name nas.home.arpa.TTL 600Type AData 192.0.2.9")
  noTtlInfo()
})
