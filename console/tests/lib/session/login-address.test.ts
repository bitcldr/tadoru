import assert from "node:assert/strict"
import { test } from "node:test"

import { ACCOUNT_PATH, navigation } from "../../../lib/navigation.ts"
import { loginAddress } from "../../../lib/session/login-address.ts"
import { nextPath } from "../../../lib/session/next-path.ts"

test("loginAddress opens the login page with the current path in next", () => {
  for (const reason of ["start", "expired"] as const) {
    assert.equal(loginAddress("/settings/dns/", reason), "/login/?next=%2Fsettings%2Fdns%2F", reason)
    assert.equal(loginAddress("/", reason), "/login/?next=%2F", reason)
  }
})

test("loginAddress opens the login page with no next after a logout", () => {
  assert.equal(loginAddress("/settings/dns/", "logout"), "/login/")
})

// The login page reads next back with nextPath. Each page of the console
// must come back as itself, with or without its last slash.
test("next from loginAddress comes back through nextPath for each page", () => {
  const paths = [...navigation.flatMap((group) => group.items.map((item) => item.path)), ACCOUNT_PATH]
  for (const path of paths) {
    for (const pathname of [path, path.length > 1 ? path.slice(0, -1) : path]) {
      const next = new URL(loginAddress(pathname, "expired"), "http://console").searchParams.get("next")
      assert.equal(nextPath(next), path, pathname)
    }
  }
})
