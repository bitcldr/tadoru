// The weight of a problem title in components/feedback/states.tsx, rendered: a title is a heading
// at 600 only while its detail shows under it. With no detail, it is one line of body text.
// Each assert compares a text or a boolean.
import assert from "node:assert/strict"

import { render, screen } from "@testing-library/react"
import { test } from "vitest"

import { Failure, ProblemLines } from "@/components/feedback/states"
import type { Problem } from "@/lib/api/problem"

const TITLED: Problem = { type: "tag:tadoru.dev,2026:busy", title: "The server is busy", status: 503 }
const DETAILED: Problem = { ...TITLED, detail: "A save of another session runs." }

for (const [name, draw] of [
  ["Failure", (problem: Problem) => <Failure problem={problem} />],
  ["ProblemLines", (problem: Problem) => <ProblemLines problem={problem} />],
] as const) {
  test(`${name} gives its title the weight 600 only while its detail shows`, () => {
    const looks: string[] = []
    for (const problem of [DETAILED, TITLED]) {
      const view = render(draw(problem))
      const title = screen.getByText("The server is busy")
      const detail = screen.queryByText("A save of another session runs.") !== null
      looks.push(`${title.className} ${detail ? "with" : "without"} detail`)
      view.unmount()
    }
    assert.deepEqual(looks, ["text-crimson font-semibold with detail", "text-crimson without detail"])
  })
}

// A needs-admin of the server names each list whose reach only an admin gives. The lines say it
// in plain words under the words of the server, one item for each list, and a grant that the
// console does not know keeps its own name.
const NEEDS_ADMIN: Problem = {
  type: "needs-admin",
  title: "This change needs an admin",
  status: 403,
  detail: "c109op is an operator, and an admin alone makes this change.",
  sources: [
    { id: "nas", grant: "private" },
    { id: "lan", grant: "proxied" },
    { id: "mirror", grant: "proxy" },
    { id: "later", grant: "tunnel" },
  ],
}

test("ProblemLines names each list of a needs-admin and its reach, under the words of the server", () => {
  const view = render(<ProblemLines problem={NEEDS_ADMIN} />)
  const items = [...view.container.querySelectorAll("li")].map((item) => item.textContent)
  assert.deepEqual(items, [
    "The change lets the list nas reach an address inside your network.",
    "The change reads the list lan from a web address that is not a known list, through the outbound proxy.",
    "The change sends the list mirror through an outbound proxy that no list goes through now.",
    "The change gives the list later a reach that only an admin gives: tunnel.",
  ])
  const texts = [...view.container.querySelectorAll("p, li")].map((line) => line.textContent ?? "")
  assert.deepEqual(texts.slice(0, 2), [NEEDS_ADMIN.title, NEEDS_ADMIN.detail])
  assert.equal(screen.getByText(NEEDS_ADMIN.title).className, "text-crimson font-semibold")
})

test("ProblemLines draws no list for a problem that names no list", () => {
  const view = render(<ProblemLines problem={{ ...NEEDS_ADMIN, sources: undefined }} />)
  assert.equal(view.container.querySelectorAll("ul").length, 0)
})
