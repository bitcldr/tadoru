// The weight of a problem title in components/feedback/states.tsx, rendered: a title is a heading
// at 600 only while its detail shows under it. With no detail, it is one line of body text
// (03-design-system.md, "Type"). Each assert compares a text or a boolean.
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
