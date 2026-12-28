// Holds the words of the Accounts page to ACCOUNTS_WORDS, the table of the
// words of the pages Accounts and Your account. Each key of the table that
// starts with "accounts." has its text in common.json, and each key that the
// helpers of features/accounts/ can give has a text. The keys of the tokens
// follow the same rule, and so do the keys of Your account.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { test } from "node:test"

import type { AccountChangeRow, AccountRow } from "../../../lib/api/accounts.ts"
import {
  accountRows,
  historyRows,
  type PasswordProblem,
  passwordProblem,
  rolePhrase,
} from "../../../features/accounts/view.ts"
import type { Phrase } from "../../../lib/phrase.ts"
import { ACCOUNTS_WORDS } from "../../fixtures/words/accounts.ts"
import { english, laterWord } from "../../helpers.ts"

function accountRowsOfTable(): (readonly [string, string])[] {
  return ACCOUNTS_WORDS.filter(([key]) => key.startsWith("accounts."))
}

function tokenRowsOfTable(): (readonly [string, string])[] {
  return ACCOUNTS_WORDS.filter(([key]) => key.startsWith("tokens."))
}

test("each accounts key of the table has the text of the table", () => {
  const rows = accountRowsOfTable()
  assert.ok(rows.length >= 50, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each tokens key of the table has the text of the table", () => {
  const rows = tokenRowsOfTable()
  assert.ok(rows.length >= 10, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each yourAccount key of the table has the text of the table", () => {
  const rows = ACCOUNTS_WORDS.filter(([key]) => key.startsWith("yourAccount."))
  assert.ok(rows.length >= 20, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each groups key of the table has the text of the table", () => {
  const rows = ACCOUNTS_WORDS.filter(([key]) => key.startsWith("groups."))
  assert.ok(rows.length >= 40, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each rights key of the table has the text of the table", () => {
  const rows = ACCOUNTS_WORDS.filter(([key]) => key.startsWith("rights."))
  assert.ok(rows.length >= 30, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("each sessions key of the table has the text of the table", () => {
  const rows = ACCOUNTS_WORDS.filter(([key]) => key.startsWith("sessions."))
  assert.ok(rows.length >= 25, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})

test("no key of the table is both a text and the parent of other keys", () => {
  const keys = ACCOUNTS_WORDS.map(([key]) => key)
  for (const key of keys) {
    assert.ok(!keys.some((other) => other.startsWith(`${key}.`)), key)
  }
})

test("the empty page of the accounts is gone", () => {
  assert.equal(english("emptyPage.accounts"), undefined)
})

test("the empty page of Your account is gone", () => {
  assert.equal(english("emptyPage.account"), undefined)
})

const TOKEN_SOURCES = [
  "features/accounts/own-tokens.tsx",
  "features/accounts/new-token.tsx",
  "features/accounts/tokens.tsx",
]

// The source of a file with no comments, so a word named only in a comment
// does not count.
function readSource(path: string): string {
  return readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1")
}

// A new token is shown once, and goes to no storage and no log. This scan holds a
// hard rule over every file of the tokens, which no rendered test can see, so it stays.
test("the new token goes to no storage and no log", () => {
  const source = TOKEN_SOURCES.map(readSource).join("\n")
  for (const word of ["localStorage", "sessionStorage", "indexedDB", "document.cookie", "console."]) {
    assert.ok(!source.includes(word), `the tokens of Your account use ${word}`)
  }
})

function account(parts: Partial<AccountRow>): AccountRow {
  return { id: "1", name: "bob", role: "operator", can_log_in: true, created_at: 1, updated_at: 1, ...parts }
}

function change(action: AccountChangeRow["action"], detail?: string, actor = "2"): AccountChangeRow {
  return { seq: 1, at: 1, actor, actor_name: "dana", action, account: "1", name: "bob", ...(detail ? { detail } : {}) }
}

test("each key that the helpers give has a text", () => {
  const rows = accountRows(
    [
      account({ id: "1" }),
      account({ id: "2", name: "dana", role: "admin", can_log_in: false }),
      account({ id: "3", name: "eve", role: laterWord("auditor") }),
    ],
    "2",
  )
  const history = historyRows([
    change("create", "viewer", "setup"),
    change("rename", "robert", "cli"),
    change("role", "admin"),
    change("display"),
    change("password"),
    change("delete"),
    change("disable"),
    change("enable"),
    change("token", "a dashboard"),
    change("token"),
    change("revoke-token"),
    change("unknown"),
    change(laterWord("something-new")),
  ])
  const phrases: Phrase[] = [
    ...rows.flatMap((row) => [row.role, row.password, ...(typeof row.label === "string" ? [] : [row.label])]),
    ...history.flatMap((row) => [
      row.what,
      ...(row.what.role ? [row.what.role] : []),
      ...(typeof row.who === "string" ? [] : [row.who]),
    ]),
    rolePhrase("viewer"),
    (passwordProblem("short", "short") as PasswordProblem).phrase,
    (passwordProblem("a long password", "another long one") as PasswordProblem).phrase,
  ]
  for (const phrase of phrases) {
    assert.equal(typeof english(phrase.key), "string", phrase.key)
  }
})
