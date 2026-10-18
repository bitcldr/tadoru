import assert from "node:assert/strict"
import { test } from "node:test"

import { loginAddress } from "../../../lib/session/login-address.ts"

test("loginAddress opens the login page with the current path in next", () => {
  assert.equal(loginAddress("/dns/zones/"), "/login/?next=%2Fdns%2Fzones%2F")
  assert.equal(loginAddress("/"), "/login/?next=%2F")
})

test("loginAddress gives null on the login and setup pages", () => {
  for (const path of ["/login/", "/login", "/setup/", "/setup"]) {
    assert.equal(loginAddress(path), null, path)
  }
})
