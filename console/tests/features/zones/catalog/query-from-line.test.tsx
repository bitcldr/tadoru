// The line of query_from of a catalog zone, features/zones/catalog/query-from-line.tsx: gray
// where the read gives no query_from or a list, with the networks in the mono face, and ochre
// where the list is empty.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import { test } from "vitest"

import { QueryFromLine } from "@/features/zones/catalog/query-from-line"

import { english } from "../../../helpers.ts"

// The words as the screen shows them: the values in place, and no tag of a component.
const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values)
    .reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))
    .replaceAll(/<\/?networks>/g, "")

for (const [query_from, key, values, color] of [
  [undefined, "zones.catalog.queryFrom", {}, "text-muted-foreground"],
  [["192.0.2.0/24"], "zones.catalog.queryFromSet", { networks: "192.0.2.0/24" }, "text-muted-foreground"],
  [[], "zones.catalog.queryFromNone", {}, "text-ochre"],
] as const) {
  test(`the line of ${key} takes ${color}`, () => {
    const { container } = render(
      <QueryFromLine zone={query_from === undefined ? {} : { query_from: [...query_from] }} />,
    )
    const line = container.querySelector("p")
    assert.equal(line?.textContent, words(key, values))
    assert.equal(line?.className, color)
  })
}

test("the networks of a query_from sit in the mono face", () => {
  render(<QueryFromLine zone={{ query_from: ["192.0.2.0/24", "2001:db8::/48"] }} />)
  const networks = screen.getByText("192.0.2.0/24, 2001:db8::/48")
  assert.equal(networks.tagName, "SPAN")
  assert.ok(networks.classList.contains("font-mono"))
})
