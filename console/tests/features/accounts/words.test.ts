// Holds the words of the Accounts page to the copy of the table "Words on the
// screen" of the design page "Accounts and Your Account". Each key of the table
// that starts with "accounts." has its text in common.json, and each key that
// the helpers of features/accounts/ can give has a text. The keys of the tokens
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

// The source of a file with no comments, so a key named only in a comment
// does not count. These scans are a guard against a key that the code no
// longer uses, not a proof that the page shows it: a key that a variable
// builds is not found, and a review checks that.
function readSource(path: string): string {
  return readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1")
}

// The keys that the tabs and the password part of Your account name in
// their source.
test("Your account uses the keys of the table", () => {
  const source = [
    "features/accounts/your-account.tsx",
    "features/accounts/own-password.tsx",
    "features/accounts/tabs.ts",
  ]
    .map(readSource)
    .join("\n")
  const used = [
    "yourAccount.title",
    "yourAccount.who",
    "yourAccount.tabs",
    "yourAccount.password",
    "yourAccount.tokensTab",
    "yourAccount.current",
    "yourAccount.new",
    "yourAccount.newHelp",
    "yourAccount.again",
    "yourAccount.endsSessions",
    "yourAccount.change",
    "yourAccount.changed",
  ]
  for (const key of used) {
    assert.ok(source.includes(`"${key}"`), `Your account does not use ${key}`)
  }
})

// The keys that the tokens part of Your account names in its source.
test("the tokens of Your account use the keys of the table", () => {
  const source = TOKEN_SOURCES.map(readSource).join("\n")
  const used = [
    "yourAccount.noTokens",
    "yourAccount.newToken",
    "yourAccount.tokenLabel",
    "yourAccount.tokenLabelHelp",
    "yourAccount.makeToken",
    "yourAccount.tokenOnce",
    "yourAccount.copy",
    "yourAccount.copied",
    "tokens.revokeTitle",
    "tokens.revokeAction",
    "tokens.revoked",
  ]
  for (const key of used) {
    assert.ok(source.includes(`"${key}"`), `the tokens of Your account do not use ${key}`)
  }
})

// A new token is shown once, and goes to no storage and no log (ADR-003).
test("the new token goes to no storage and no log", () => {
  const source = TOKEN_SOURCES.map(readSource).join("\n")
  for (const word of ["localStorage", "sessionStorage", "indexedDB", "document.cookie", "console."]) {
    assert.ok(!source.includes(word), `the tokens of Your account use ${word}`)
  }
})

// The keys that the page and its dialogs name in their source.
test("the page and its dialogs use the keys of the table", () => {
  const source = [
    "features/accounts/page.tsx",
    "features/accounts/form.tsx",
    "features/accounts/table.tsx",
    "features/accounts/new-form.tsx",
    "features/accounts/edit-form.tsx",
    "features/accounts/password-form.tsx",
    "features/accounts/tokens.tsx",
    "features/accounts/history.tsx",
  ]
    .map(readSource)
    .join("\n")
  const used = [
    "accounts.title",
    "accounts.readAgain",
    "accounts.new",
    "accounts.name",
    "accounts.nameHelp",
    "accounts.display",
    "accounts.displayHelp",
    "accounts.role",
    "accounts.password",
    "accounts.changed",
    "accounts.yourAccount",
    "accounts.actions",
    "accounts.edit",
    "accounts.setPassword",
    "accounts.setPasswordOf",
    "accounts.remove",
    "accounts.newPassword",
    "accounts.passwordAgain",
    "accounts.sessionsEnd",
    "accounts.create",
    "accounts.saveEdit",
    "accounts.created",
    "accounts.noPassword",
    "accounts.edited",
    "accounts.passwordDone",
    "accounts.removeTitle",
    "accounts.removeDescription",
    "accounts.removeAction",
    "accounts.removed",
    "accounts.history",
    "accounts.historyWhen",
    "accounts.historyWho",
    "accounts.historyWhat",
    "accounts.historyEmpty",
    "accounts.historyOlder",
    "accounts.historyOldest",
    "tokens.title",
    "tokens.token",
    "tokens.label",
    "tokens.account",
    "tokens.made",
    "tokens.empty",
    "tokens.revoke",
    "tokens.revokeTitle",
    "tokens.revokeAction",
    "tokens.revoked",
  ]
  for (const key of used) {
    assert.ok(source.includes(`"${key}"`), `the page does not use ${key}`)
  }
})

function account(parts: Partial<AccountRow>): AccountRow {
  return { id: "1", name: "bob", role: "operator", can_log_in: true, created_at: 1, updated_at: 1, ...parts }
}

function change(action: string, detail?: string, actor = "2"): AccountChangeRow {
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
    change("token", "a dashboard"),
    change("token"),
    change("revoke-token"),
    change("something-new"),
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
