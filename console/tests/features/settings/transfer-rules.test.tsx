// The rules of who can transfer a zone on the DNS page, TableField of
// features/settings/table-field.tsx and ValueView of features/settings/value.tsx, rendered, for the
// rules that name TSIG keys. GET /api/server gives `from` and `key` of a rule as null where the
// file leaves them out. A row and the review show the keys, and the dialog keeps a rule of a key
// alone with `from` as null, which PATCH /api/server takes. Each assert compares a text, never an
// element.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { TableField } from "@/features/settings/table-field"
import { ValueView } from "@/features/settings/value"
import { FIELDS, type Field } from "@/lib/drafts/fields"
import { rulesOf, withRules } from "@/lib/drafts/rules"

import { english, readFixture } from "../../helpers.ts"

// The English text of a key, with its values and without the tags of the mono face.
const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values)
    .reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))
    .replaceAll(/<\/?(networks|keys)>/g, "")

const FIELD: Field = (() => {
  const field = FIELDS.find((other) => other.file === "server" && other.key === "zones.transfer.allow")
  assert.ok(field !== undefined)
  return withRules(field, rulesOf(readFixture(), "server"))
})()

// The rules as GET /api/server reads them: a key alone, both, and networks alone.
const RULES = [
  { from: null, key: ["xfr.example"] },
  { from: ["192.0.2.53"], key: ["a.example", "b.example"] },
  { from: ["198.51.100.0/28"], key: null },
]

test("each row of the rules says its networks, its keys or both", () => {
  render(<TableField id="rules" field={FIELD} value={RULES} input="" writer={false} onInput={() => undefined} />)
  const lines = screen.getAllByRole("listitem").map((item) => item.textContent)
  assert.deepEqual(lines, [
    words("settings.table.ruleKey_one", { keys: "xfr.example" }),
    words("settings.table.ruleFromKey", { networks: "192.0.2.53", keys: "a.example, b.example" }),
    words("settings.table.ruleFrom", { networks: "198.51.100.0/28" }),
  ])
})

test("the review says the keys of each rule", () => {
  const { container } = render(<ValueView value={RULES} field={FIELD} />)
  assert.deepEqual(
    [...container.querySelectorAll(":scope > span > span")].map((line) => line.textContent),
    [
      words("settings.table.theRuleKey_one", { keys: "xfr.example" }),
      words("settings.table.theRuleFromKey", { networks: "192.0.2.53", keys: "a.example, b.example" }),
      words("settings.table.theRule", { networks: "198.51.100.0/28" }),
    ],
  )
})

test("Done on a rule of a key alone keeps the rule as the read gave it, with from null", async () => {
  const user = userEvent.setup()
  const inputs: string[] = []
  render(
    <TableField
      id="rules"
      field={FIELD}
      value={RULES}
      input={JSON.stringify(RULES)}
      writer
      onInput={(_, input) => inputs.push(input)}
    />,
  )
  await user.click(screen.getByRole("button", { name: words("settings.table.editLabel", { suffix: "xfr.example" }) }))
  const dialog = await screen.findByRole("dialog")
  // The title is the words of the rule, with the key in the mono face.
  assert.equal(
    within(dialog).getByText("xfr.example", { selector: "span.font-mono" }).parentElement?.textContent,
    words("settings.table.editRuleKey_one", { keys: "xfr.example" }),
  )
  const label = (member: string) => words(`settingsTableMembers.zones.transfer.allow.${member}.label`)
  assert.equal((within(dialog).getByRole("textbox", { name: label("from") }) as HTMLTextAreaElement).value, "")
  assert.equal(
    (within(dialog).getByRole("textbox", { name: label("key") }) as HTMLTextAreaElement).value,
    "xfr.example",
  )
  await user.click(within(dialog).getByRole("button", { name: words("settings.table.done") }))
  assert.deepEqual(JSON.parse(inputs.at(-1) ?? "null"), RULES)
})

test("Done on a rule with no network and no key says to add one", async () => {
  const user = userEvent.setup()
  const inputs: string[] = []
  render(
    <TableField id="rules" field={FIELD} value={[]} input="[]" writer onInput={(_, input) => inputs.push(input)} />,
  )
  await user.click(screen.getByRole("button", { name: words("settings.table.add.zones.transfer.allow") }))
  const dialog = await screen.findByRole("dialog")
  await user.click(within(dialog).getByRole("button", { name: words("settings.table.done") }))
  await within(dialog).findByText(words("settings.table.ruleNeedsOne"))
  assert.deepEqual(inputs, [])
  // A key alone is enough, and the new rule holds no from.
  const label = words("settingsTableMembers.zones.transfer.allow.key.label")
  await user.type(within(dialog).getByRole("textbox", { name: label }), "xfr.example")
  await user.click(within(dialog).getByRole("button", { name: words("settings.table.done") }))
  assert.deepEqual(JSON.parse(inputs.at(-1) ?? "null"), [{ key: ["xfr.example"] }])
})

test("two rules of the same networks and other keys have their own Edit, Remove and title", async () => {
  const user = userEvent.setup()
  const rules = [
    { from: ["192.0.2.53"], key: ["a.example"] },
    { from: ["192.0.2.53"], key: ["b.example"] },
  ]
  render(
    <TableField
      id="rules"
      field={FIELD}
      value={rules}
      input={JSON.stringify(rules)}
      writer
      onInput={() => undefined}
    />,
  )
  for (const name of ["192.0.2.53, a.example", "192.0.2.53, b.example"]) {
    assert.equal(screen.getAllByRole("button", { name: words("settings.table.editLabel", { suffix: name }) }).length, 1)
    assert.equal(
      screen.getAllByRole("button", { name: words("settings.table.removeLabel", { suffix: name }) }).length,
      1,
    )
  }
  await user.click(
    screen.getByRole("button", { name: words("settings.table.editLabel", { suffix: "192.0.2.53, b.example" }) }),
  )
  const dialog = await screen.findByRole("dialog")
  assert.equal(
    within(dialog).getByText("b.example", { selector: "span.font-mono" }).parentElement?.textContent,
    words("settings.table.editRuleFromKey_one", { networks: "192.0.2.53", keys: "b.example" }),
  )
})
