// No assert of a test takes an element of the page. console/element-asserts of
// scripts/element-asserts.ts holds the rule by the type of each value. Each case here runs through
// the lint only, and none of them runs as a test: a failed assert on an element takes all the
// memory of the machine.
import assert from "node:assert/strict"
import { join } from "node:path"
import { test } from "node:test"

import { ESLint } from "eslint"

import { ROOT } from "./helpers.ts"

// The config of the repository, as the lint of the app runs it.
const repository = new ESLint({ cwd: ROOT })

// The parser reads types only for a file of the project, so each case stands in for this file.
const FILE = join(ROOT, "tests", "eslint-element-asserts.test.ts")

const HEAD = `import assert, { equal } from "node:assert/strict"
import { type TestContext } from "node:test"
import { screen } from "@testing-library/react"

const box = document.createElement("div")
const find = () => document.querySelector("p")
const first = <T extends Element>(items: T[], other: T) => assert.equal(items[0] ?? other, other)
const inTest = (t: TestContext) => t.assert.equal(box, null)
`

// The text of each value that the rule refuses, from the line of the case.
async function refused(line: string): Promise<string[]> {
  const text = `${HEAD}${line}\n`
  const [result] = await repository.lintText(text, { filePath: FILE })
  assert.ok(result, "ESLint gave no result")
  assert.deepEqual(
    result.messages.filter((message) => message.fatal).map((message) => message.message),
    [],
  )
  const lines = text.split("\n")
  return result.messages
    .filter((message) => message.ruleId === "console/element-asserts" && message.line > HEAD.split("\n").length - 1)
    .map((message) => (lines[message.line - 1] ?? "").slice(message.column - 1, (message.endColumn ?? 0) - 1))
}

const BAD: [line: string, values: string[]][] = [
  ['assert.equal(document.querySelector("p"), null)', ['document.querySelector("p")']],
  ['assert.equal(screen.queryByRole("dialog"), null)', ['screen.queryByRole("dialog")']],
  ["assert.strictEqual(find(), null)", ["find()"]],
  ["assert.notEqual(find(), null)", ["find()"]],
  ["assert.equal(document.activeElement, box)", ["document.activeElement", "box"]],
  ["assert.equal(document.activeElement?.parentElement, undefined)", ["document.activeElement?.parentElement"]],
  ["equal(box.firstChild, null)", ["box.firstChild"]],
  ['assert.deepEqual(screen.queryAllByRole("row"), [])', ['screen.queryAllByRole("row")']],
  ['assert.deepEqual(document.querySelectorAll("p"), [])', ['document.querySelectorAll("p")']],
  ["assert.deepEqual([box.children], [])", ["[box.children]"]],
  ["assert.deepEqual({ current: box }, {})", ["{ current: box }"]],
  ["assert.deepEqual(new Map([[1, box]]), new Map())", ["new Map([[1, box]])"]],
  ["assert.deepEqual(new Set([box]), new Set())", ["new Set([box])"]],
  ["assert.ifError(box)", ["box"]],
  ["assert.deepEqual(box.classList, [])", ["box.classList"]],
  ["assert.deepEqual(box.style, {})", ["box.style"]],
  ['assert.equal(new Event("x").target, null)', ['new Event("x").target']],
]

const GOOD = [
  "assert.equal(find() === null, true)",
  "assert.equal(document.activeElement === box, true)",
  "assert.equal(document.activeElement?.textContent, null)",
  'assert.equal(screen.queryAllByRole("row").length, 0)',
  'assert.deepEqual(screen.queryAllByRole("row").map((row) => row.textContent), [])',
  "assert.ok(find())",
  'assert(find(), "a paragraph")',
  "assert.throws(() => box.remove())",
  'await assert.rejects(screen.findByRole("dialog"))',
  "assert.deepEqual({ name: 'a', at: new Date(0) }, {})",
  'assert.equal(box.classList.contains("on"), true)',
  "assert.deepEqual([...box.classList], [])",
  "assert.equal(new AbortController().signal, null)",
  "Object.is(find(), null)",
]

for (const [line, values] of BAD) {
  test(`the lint refuses ${line}`, async () => {
    assert.deepEqual(await refused(line), values)
  })
}

for (const line of GOOD) {
  test(`the lint takes ${line}`, async () => {
    assert.deepEqual(await refused(line), [])
  })
}

test("the lint refuses an element of a type parameter and of the asserts of a test context", async () => {
  const [result] = await repository.lintText(HEAD, { filePath: FILE })
  const lines = result?.messages.filter((message) => message.ruleId === "console/element-asserts")
  assert.deepEqual(
    lines?.map((message) => message.line),
    [7, 7, 8],
  )
})

test("the lint refuses expect of Vitest, which the rule does not read", async () => {
  const [result] = await repository.lintText('import { expect, test } from "vitest"\n', { filePath: FILE })
  const imports = result?.messages.filter((message) => message.ruleId === "no-restricted-imports")
  assert.deepEqual(
    imports?.map((message) => message.message),
    ["'expect' import from 'vitest' is restricted. Use assert of node:assert/strict."],
  )
})
