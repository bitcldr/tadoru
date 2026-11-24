// The message of a reply of the DNS client, AskedMessage of features/dns-client/message.tsx,
// rendered: the header, EDNS and the sections, with each word that the view names itself. The
// helpers of features/dns-client/reply.ts give the other words, and words.test.ts holds them to the
// table of words. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { AskedMessage } from "@/features/dns-client/message"
import i18n from "@/i18n"
import type { DnsClientMessage, DnsClientReply } from "@/lib/api/dns-client"
import { makeQueryClient } from "@/lib/api/query-client"

import { MESSAGE_WORDS } from "./message-words.ts"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const MESSAGE: DnsClientMessage = {
  id: 4242,
  opcode: "QUERY",
  rcode: "NOERROR",
  flags: { qr: true, aa: false, tc: false, rd: true, ra: true, ad: false, cd: false },
  counts: { question: 1, answer: 1, authority: 0, additional: 1 },
  question: [{ name: "example.com.", class: "IN", type: "A" }],
  answer: [{ owner: "example.com.", ttl: 300, class: "IN", type: "A", data: "192.0.2.1", wire_ttl: 3600 }],
  authority: [],
  additional: [],
  edns: {
    version: 0,
    payload_size: 1232,
    dnssec_ok: true,
    extended_errors: [{ code: 18, name: "Prohibited", text: "not for you" }],
    options: [{ code: 10, length: 8 }],
  },
}

function reply(message: DnsClientMessage, outcome = "answered"): DnsClientReply {
  return {
    server: { address: "192.0.2.53", port: 53, resolved: ["192.0.2.53"] },
    outcome: outcome as DnsClientReply["outcome"],
    attempts: [],
    message,
  }
}

function mount(asked: DnsClientReply) {
  const message = asked.message
  assert.ok(message)
  return render(
    <QueryClientProvider client={makeQueryClient()}>
      <AskedMessage reply={asked} message={message} />
    </QueryClientProvider>,
  )
}

// The text that the page shows for each word of the message: the words as they show, with the
// values of this message.
const SHOWN: Readonly<Record<string, string>> = {
  "dnsClient.edns.bytes": words("dnsClient.edns.bytes", { size: 1232 }),
  "dnsClient.wireTtl": words("dnsClient.wireTtl", { ttl: 3600 }),
}
const shown = (key: string) => SHOWN[key] ?? words(key)

test("the message shows each word that its view names, in the message that holds it", async () => {
  const user = userEvent.setup()
  const seen = new Set<string>()
  // A word shows where an element or a run of text holds it whole, so a short word such as "ID"
  // does not count inside a longer text.
  const look = () => {
    const texts = new Set<string>()
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT)
    for (let node = walker.nextNode(); node !== null; node = walker.nextNode()) {
      texts.add((node.textContent ?? "").trim())
    }
    for (const key of MESSAGE_WORDS) if (texts.has(shown(key))) seen.add(key)
  }
  // A full answer: flags, EDNS with an error and its text, a record with the TTL on the wire, and
  // an empty section. The tip of a TTL holds the words of the TTL of a reply.
  const full = mount(reply(MESSAGE))
  look()
  await user.click(screen.getAllByRole("button", { name: words("recordLine.ttl") })[0] as HTMLElement)
  await screen.findByText(words("dnsClient.ttlInfo"))
  look()
  full.unmount()
  // No flag set.
  const bare = mount(
    reply({ ...MESSAGE, flags: { qr: false, aa: false, tc: false, rd: false, ra: false, ad: false, cd: false } }),
  )
  look()
  bare.unmount()
  // A reply too large for the console to show its records.
  mount(reply(MESSAGE, "too-large"))
  look()
  assert.deepEqual(
    MESSAGE_WORDS.filter((key) => !seen.has(key)),
    [],
  )
})

test("an error of EDNS shows the words of the server after its label, in their own direction", () => {
  mount(reply(MESSAGE))
  const text = screen.getByText("not for you")
  assert.equal(text.tagName, "BDI")
  assert.equal(text.parentElement?.textContent, `${words("dnsClient.edns.errorText")} not for you`)
})
