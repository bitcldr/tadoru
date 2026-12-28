import assert from "node:assert/strict"
import { test } from "node:test"

import { ACCOUNT_TABS, ACCOUNTS_TABS, accountsTab, accountTab } from "../../../features/accounts/tabs.ts"
import { english } from "../../helpers.ts"

test("Your account has its four tabs, password first", () => {
  assert.deepEqual(
    ACCOUNT_TABS.map((tab) => [tab.id, tab.label]),
    [
      ["password", "yourAccount.passwordTab"],
      ["tokens", "yourAccount.tokensTab"],
      ["sessions", "sessions.title"],
      ["rights", "rights.title"],
    ],
  )
})

test("each tab of Your account has a label with English text", () => {
  for (const tab of ACCOUNT_TABS) {
    const text = english(tab.label)
    assert.equal(typeof text, "string", tab.id)
    assert.notEqual((text as string).trim(), "", tab.id)
  }
})

test("the ?tab= parameter gives its tab", () => {
  assert.equal(accountTab("password"), "password")
  assert.equal(accountTab("tokens"), "tokens")
  assert.equal(accountTab("sessions"), "sessions")
  assert.equal(accountTab("rights"), "rights")
})

test("no parameter, and an id that no tab has, give the password tab", () => {
  assert.equal(accountTab(null), "password")
  assert.equal(accountTab(""), "password")
  assert.equal(accountTab("Tokens"), "password")
  assert.equal(accountTab("history"), "password")
})

test("the Accounts page has five tabs, the accounts first, each with a label", () => {
  assert.deepEqual(
    ACCOUNTS_TABS.map((tab) => [tab.id, english(tab.label)]),
    [
      ["accounts", "Accounts"],
      ["groups", "Groups"],
      ["tokens", "Tokens"],
      ["sessions", "Sessions"],
      ["history", "History"],
    ],
  )
  for (const { id } of ACCOUNTS_TABS) assert.equal(accountsTab(id), id)
  for (const value of [null, "", "password"]) assert.equal(accountsTab(value), "accounts")
})
