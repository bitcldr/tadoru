// The page of the DNS client keeps nothing of a query in its address: its route in app/router.tsx
// reads no query string, and the page opens with an empty form whatever the address holds. The
// form is in form.test.tsx. Each assert compares a text or a boolean, never an element.
import assert from "node:assert/strict"

import { screen } from "@testing-library/react"
import { test } from "vitest"

import { makeRouter } from "@/app/router"
import { DnsClientPage } from "@/features/dns-client/page"
import i18n from "@/i18n"
import { makeQueryClient } from "@/lib/api/query-client"

import { renderPage, serve } from "../../render-page.tsx"

const words = (key: string) => i18n.t(key)

test("the route of the DNS client reads no query string", () => {
  const router = makeRouter(makeQueryClient())
  const route = Object.values(router.routesById).find((each) => each.fullPath === "/tools/dns-client")
  assert.ok(route, "the router has no route of the DNS client")
  assert.equal(route.options.validateSearch === undefined, true, "the route has a validateSearch")
})

test("an address with a server and a name opens the page with an empty form", async () => {
  serve(() => undefined)
  renderPage(DnsClientPage, {
    route: "tools/dns-client",
    at: "/tools/dns-client/?server=https%3A%2F%2Fdns.example%2Ftoken&name=example.com",
  })
  const name = await screen.findByLabelText(words("dnsClient.name"))
  assert.equal((name as HTMLInputElement).value, "")
  const server = screen.getByRole("combobox", { name: words("dnsClient.server") })
  assert.equal((server as HTMLInputElement).value, "")
  assert.ok(screen.getByText(words("dnsClient.before")))
})
