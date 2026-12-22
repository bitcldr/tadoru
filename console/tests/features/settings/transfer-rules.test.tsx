// The rules of who can transfer a zone on the DNS page, TableField of
// features/settings/table-field.tsx and ValueView of features/settings/value.tsx, rendered, for the
// rules that name TSIG keys, pins of client certificates, and TLS or QUIC. GET /api/server gives
// `from`, `key` and `client_certificate` of a rule as null where the file leaves them out, and
// always gives `encrypted`. A row and the review show each condition, and the dialog keeps a rule
// of a key alone or of pins alone with `from` as null, which PATCH /api/server takes. Each assert
// compares a text, never an element.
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
    .replaceAll(/<\/?(networks|keys|pins)>/g, "")

// A pin of a client certificate: the SHA-256 of its public key, in base64.
const PIN = "mN2v8w1b4k5Q0G7dXJ9a2yQe6LwT3rR1uH5pZcVnPs8="

const FIELD: Field = (() => {
  const field = FIELDS.find((other) => other.file === "server" && other.key === "zones.transfer.allow")
  assert.ok(field !== undefined)
  return withRules(field, rulesOf(readFixture(), "server"))
})()

// The rules as GET /api/server reads them: a key alone, both, networks alone, and a pin alone over
// TLS or QUIC.
const RULES = [
  { from: null, key: ["xfr.example"], client_certificate: null, encrypted: false },
  { from: ["192.0.2.53"], key: ["a.example", "b.example"], client_certificate: null, encrypted: false },
  { from: ["198.51.100.0/28"], key: null, client_certificate: null, encrypted: false },
  { from: null, key: null, client_certificate: [PIN], encrypted: true },
]

test("each row of the rules says its networks, its keys, its pins and its channel", () => {
  render(<TableField id="rules" field={FIELD} value={RULES} input="" writer={false} onInput={() => undefined} />)
  const lines = screen.getAllByRole("listitem").map((item) => item.textContent)
  assert.deepEqual(lines, [
    words("settings.table.ruleKey_one", { keys: "xfr.example" }),
    words("settings.table.ruleFrom", { networks: "192.0.2.53" }) +
      words("settings.table.ruleAndKey", { keys: "a.example, b.example" }),
    words("settings.table.ruleFrom", { networks: "198.51.100.0/28" }),
    words("settings.table.rulePin_one", { pins: PIN }) + words("settings.table.ruleEncrypted"),
  ])
  // The pin is in the mono face.
  assert.equal(screen.getByText(PIN, { selector: "span.font-mono" }).textContent, PIN)
})

test("the review says the keys of each rule", () => {
  const { container } = render(<ValueView value={RULES} field={FIELD} />)
  assert.deepEqual(
    [...container.querySelectorAll(":scope > span > span")].map((line) => line.textContent),
    [
      words("settings.table.theRuleKey_one", { keys: "xfr.example" }),
      words("settings.table.theRule", { networks: "192.0.2.53" }) +
        words("settings.table.ruleAndKey", { keys: "a.example, b.example" }),
      words("settings.table.theRule", { networks: "198.51.100.0/28" }),
      words("settings.table.theRulePin_one", { pins: PIN }) + words("settings.table.ruleEncrypted"),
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
    words("settings.table.editTitle.zones.transfer.allow", { networks: "192.0.2.53" }) +
      words("settings.table.ruleAndKey_one", { keys: "b.example" }),
  )
})

test("the dialog edits the pins and the switch of a rule, and Done keeps the rest of the read", async () => {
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
  await user.click(screen.getByRole("button", { name: words("settings.table.editLabel", { suffix: PIN }) }))
  const dialog = await screen.findByRole("dialog")
  assert.equal(
    within(dialog).getByText(PIN, { selector: "span.font-mono" }).parentElement?.textContent,
    words("settings.table.editRulePin_one", { pins: PIN }) + words("settings.table.ruleEncrypted"),
  )
  const label = (member: string) => words(`settingsTableMembers.zones.transfer.allow.${member}.label`)
  const pins = within(dialog).getByRole("textbox", { name: label("client_certificate") }) as HTMLTextAreaElement
  assert.equal(pins.value, PIN)
  const channel = within(dialog).getByRole("switch", { name: label("encrypted") })
  assert.equal(channel.getAttribute("aria-checked"), "true")
  // The help of the switch is beside it.
  assert.equal(
    document.getElementById(channel.getAttribute("aria-describedby") ?? "")?.textContent,
    words("settingsTableMembers.zones.transfer.allow.encrypted.help"),
  )
  await user.click(channel)
  await user.click(within(dialog).getByRole("button", { name: words("settings.table.done") }))
  // The switch turned off sends false, and the rule of a pin alone keeps from and key as null.
  assert.deepEqual(JSON.parse(inputs.at(-1) ?? "null").at(-1), { ...RULES[3], encrypted: false })
})

test("a new rule of a pin alone over TLS or QUIC holds no from, and the switch alone is no rule", async () => {
  const user = userEvent.setup()
  const inputs: string[] = []
  render(
    <TableField id="rules" field={FIELD} value={[]} input="[]" writer onInput={(_, input) => inputs.push(input)} />,
  )
  await user.click(screen.getByRole("button", { name: words("settings.table.add.zones.transfer.allow") }))
  const dialog = await screen.findByRole("dialog")
  const label = (member: string) => words(`settingsTableMembers.zones.transfer.allow.${member}.label`)
  const channel = within(dialog).getByRole("switch", { name: label("encrypted") })
  assert.equal(channel.getAttribute("aria-checked"), "false")
  await user.click(channel)
  await user.click(within(dialog).getByRole("button", { name: words("settings.table.done") }))
  await within(dialog).findByText(words("settings.table.ruleNeedsOne"))
  assert.deepEqual(inputs, [])
  await user.type(within(dialog).getByRole("textbox", { name: label("client_certificate") }), PIN)
  await user.click(within(dialog).getByRole("button", { name: words("settings.table.done") }))
  assert.deepEqual(JSON.parse(inputs.at(-1) ?? "null"), [{ client_certificate: [PIN], encrypted: true }])
})

test("a click on the row of a rule opens it", async () => {
  const user = userEvent.setup()
  render(
    <TableField
      id="rules"
      field={FIELD}
      value={RULES}
      input={JSON.stringify(RULES)}
      writer
      onInput={() => undefined}
    />,
  )
  const row = screen.getAllByRole("listitem")[2]
  assert.ok(row)
  await user.click(row)
  assert.equal((await screen.findByRole("dialog")).textContent?.includes("198.51.100.0/28"), true)
})
