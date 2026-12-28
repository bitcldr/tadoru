// Holds the words of the login and setup pages to WORDS, their table of words. Each key of the
// table has its text in common.json.
import assert from "node:assert/strict"
import { test } from "node:test"

import { english } from "../../helpers.ts"

// The words of the login and setup pages. Each row is a key of common.json and its English text. A
// change of a word changes this table and common.json together.
const WORDS: readonly (readonly [string, string])[] = [
  ["login.title", "Log in to Tadoru"],
  ["login.description", "Use your account on this server."],
  ["login.welcomeTitle", "Follow every answer."],
  ["login.welcomeDescription", "Understand the DNS activity on your network."],
  ["login.queryActivity", "Query activity"],
  ["login.queryActivityDescription", "See what devices ask for and how the server answers."],
  ["login.blockingRules", "Blocking rules"],
  ["login.blockingRulesDescription", "Allow or block names across your network."],
  ["login.dnsZones", "DNS zones"],
  ["login.dnsZonesDescription", "Manage the DNS records served by this node."],
  ["login.user", "User name"],
  ["login.password", "Password"],
  ["login.showPassword", "Show password"],
  ["login.hidePassword", "Hide password"],
  ["login.capsLock", "Caps Lock is on."],
  ["login.submit", "Log in"],
  ["login.setupLink", "First time here? Set up the first administrator"],
  ["login.noAdmin", "This server has no administrator yet. Make one with the setup token first."],
  ["login.setUpNow", "Set up Tadoru"],
  ["login.codeTitle", "Enter your code"],
  ["code.label", "Code"],
  ["code.help", "Open the app on your phone. Or enter a recovery code."],
  ["login.back", "Back"],
  ["code.refused.needed", "This account needs a code too."],
  ["code.refused.wrong", "That code is wrong, or it was used before. Wait for the next one."],
  ["code.refused.invalid", "A code has 6 digits. A recovery code has 16 characters."],
  ["code.refused.tooMany", "Too many wrong codes. A recovery code still works."],
  ["code.refused.clock", "The clock of the server is wrong, so it cannot read a code. A recovery code works."],
  ["setup.title", "Set up Tadoru"],
  ["setup.token", "Setup token"],
  [
    "setup.tokenHelp",
    "The server writes this token to the file setup-token in its state root, for example /var/lib/tadoru/setup-token. Read it on the machine that runs the server.",
  ],
  ["setup.user", "User name"],
  ["setup.password", "Password"],
  ["setup.passwordHelp", "At least 12 characters"],
  ["setup.submit", "Make the administrator"],
  ["setup.userHelp", "Use lower case letters, digits, and the characters - _ and . (64 characters at most)"],
  ["setup.done", "Administrator made. Log in with the new name and password."],
  ["setup.loginLink", "Have an account? Log in"],
  ["setup.exists", "This server has an administrator. Log in with an account that it has."],
  ["setup.newToken", "The token in the file setup-token no longer works. Restart the server, and it writes a new one."],
]

test("each key of the table has the text of the table", () => {
  const rows = WORDS
  assert.ok(rows.length >= 30, `the table gave only ${rows.length} rows`)
  for (const [key, text] of rows) {
    assert.equal(english(key), text, key)
  }
})
