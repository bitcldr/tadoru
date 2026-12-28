// The field "Server" of the DNS client, ServerBox of features/dns-client/server-box.tsx, in the
// form of features/dns-client/form.tsx, rendered. The text can hold a token in the path of a DoH
// server, so the browser keeps no list of what the user types, does not check its spelling, and
// no hidden input of the form holds the text. The list under the field is the public services and
// the listeners of this node. A click in the field opens nothing, the button with the arrow opens
// the whole list, typing opens the matches, and Enter on an entry picks it and sends nothing. The
// rules are pure functions of features/dns-client/servers.ts, with their tests in servers.test.ts.
// Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test, vi } from "vitest"

import { AskForm } from "@/features/dns-client/form"
import i18n from "@/i18n"
import type { DnsClientQuery } from "@/lib/api/dns-client"
import { makeQueryClient } from "@/lib/api/query-client"
import type { Session } from "@/lib/session/store"

import { json, problem, sessionOf } from "../../helpers.ts"
import { serve } from "../../render-page.tsx"

const seat = vi.hoisted(() => ({ session: null as Session | null }))
vi.mock("@/contexts/session", () => ({ useSession: () => seat.session }))

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

// The listeners of this node, or a read of the node that failed.
const NODE = {
  listen: ["127.0.0.1:5300"],
  tls_listen: ["127.0.0.1"],
  tls_server_name: "dns.example",
}

function mount(node: "listeners" | "failed" = "listeners", account = sessionOf("admin")) {
  seat.session = account
  const { calls } = serve((_request, path) => {
    if (path !== "/api/node") return undefined
    return node === "listeners" ? json(NODE) : problem(500, { type: "about:blank", title: "Internal Server Error" })
  })
  const asks: DnsClientQuery[] = []
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <AskForm id="ask" refusal={{}} busy={false} onAsk={(query) => asks.push(query)} onLockChange={() => undefined} />
    </QueryClientProvider>,
  )
  return { asks, calls }
}

const input = () => {
  const found = document.getElementById("ask-server")
  assert.ok(found instanceof HTMLInputElement, "Server has no input with the id of its field")
  return found
}
const openButton = () => screen.getByRole("button", { name: words("dnsClient.servers.open") })
const listOpen = () => screen.queryByRole("listbox") !== null

// The labels of the groups of the open list, in order.
const groupLabels = () =>
  within(screen.getByRole("listbox"))
    .getAllByRole("group")
    .map((group) => document.getElementById(group.getAttribute("aria-labelledby") ?? "")?.textContent ?? "")

test("the browser keeps no list of what the user types in Server, and does not check its spelling", () => {
  mount()
  assert.equal(input().getAttribute("autocomplete"), "off")
  assert.equal(input().getAttribute("spellcheck"), "false")
  // The label of the field names the input.
  assert.equal(screen.getByRole("combobox", { name: words("dnsClient.server") }).id, "ask-server")
})

test("no input of the form holds the text of Server", async () => {
  const user = userEvent.setup()
  mount()
  const text = "https://dns.example/secret-token"
  await user.type(input(), text)
  await user.keyboard("{Escape}")
  const form = input().closest("form")
  assert.ok(form)
  // The data that the form would send holds no copy of the text, so no input of the list has a
  // name.
  const values = [...new FormData(form).values()].map(String)
  assert.deepEqual(
    values.filter((value) => value.includes("secret-token")),
    [],
  )
  assert.deepEqual(
    [...form.querySelectorAll("input[name]")].map((each) => each.getAttribute("name")),
    [],
  )
})

test("a click in the field opens nothing, and the button with the arrow opens the whole list", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(input())
  assert.equal(listOpen(), false, "a click in the field opened the list")
  await user.click(openButton())
  await screen.findByRole("listbox")
  // The public services, then this node, which the read of the settings page gives.
  await waitFor(() =>
    assert.deepEqual(
      groupLabels(),
      ["cloudflare", "quad9", "google", "local"].map((provider) => words(`dnsClient.servers.${provider}`)),
    ),
  )
  const options = screen.getAllByRole("option").map((option) => option.firstElementChild?.textContent)
  assert.ok(options.includes("127.0.0.1:5300"), "the list has no listener of this node")
  assert.ok(options.includes("tls://dns.example (127.0.0.1)"), "the list has no encrypted listener of this node")
})

test("with no read of the node, the list has the public services alone, and says so", async () => {
  const user = userEvent.setup()
  mount("failed")
  await user.click(openButton())
  await screen.findByText(words("dnsClient.servers.unread"))
  assert.deepEqual(
    groupLabels(),
    ["cloudflare", "quad9", "google"].map((provider) => words(`dnsClient.servers.${provider}`)),
  )
})

test("an account that cannot see the settings of the node gets the public services, and sends no read", async () => {
  const user = userEvent.setup()
  const { calls } = mount("listeners", sessionOf("limited", { sections: [{ section: "dns_client", level: "modify" }] }))
  await user.click(openButton())
  await screen.findByRole("listbox")
  assert.equal(groupLabels().length, 3)
  assert.equal(calls.length, 0)
})

test("typing opens the matches of the text, and the list never takes in the text", async () => {
  const user = userEvent.setup()
  mount()
  await user.type(input(), "quad")
  await screen.findByRole("listbox")
  await waitFor(() => assert.deepEqual(groupLabels(), [words("dnsClient.servers.quad9")]))
  const options = screen.getAllByRole("option").map((option) => option.firstElementChild?.textContent ?? "")
  assert.equal(options.includes("quad"), false, "the list holds the typed text")
  await user.clear(input())
  await user.type(input(), "no-such-server.example")
  await screen.findByText(words("dnsClient.servers.none"))
  assert.equal(screen.queryAllByRole("option").length, 0)
})

test("Enter on an entry puts its text in the field and sends nothing, and the user can change it", async () => {
  const user = userEvent.setup()
  const { asks } = mount()
  // With a name, the form would send at once.
  await user.type(document.getElementById("ask-name") as HTMLElement, "example.com")
  await user.click(openButton())
  await screen.findByRole("listbox")
  await user.keyboard("{ArrowDown}")
  const first = screen.getAllByRole("option")[0]?.firstElementChild?.textContent ?? ""
  assert.notEqual(first, "")
  await user.keyboard("{Enter}")
  await waitFor(() => assert.equal(input().value, first))
  await user.type(input(), "#x")
  assert.equal(input().value, `${first}#x`)
  assert.equal(asks.length, 0, "Enter on an entry sent the form")
})

test("Escape keeps the typed text: the first closes the list, the second loses nothing", async () => {
  const user = userEvent.setup()
  mount()
  await user.type(input(), "192.0.2.53")
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(listOpen(), false))
  await user.keyboard("{Escape}")
  assert.equal(input().value, "192.0.2.53")
})
