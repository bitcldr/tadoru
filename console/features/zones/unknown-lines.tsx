import { ProblemLines } from "@/components/feedback/states"
import { hasWords } from "@/features/zones/unknown-outcome"
import type { Problem } from "@/lib/api/problem"

type Props = {
  // What takes the focus after the save.
  id?: string
  // The line of the unknown outcome.
  words: string
  // The last answer of the server.
  problem: Problem
}

// The line of a save with an unknown outcome. Where the last answer has words of its own, such as a
// right that the user lost, they stand under it, because they say what stops the next try.
export function UnknownLines({ id, words, problem }: Props) {
  return (
    <div id={id} tabIndex={-1} role="alert" className="flex flex-col gap-2 text-sm outline-none">
      <p className="text-crimson">{words}</p>
      {hasWords(problem) ? <ProblemLines problem={problem} live={false} /> : null}
    </div>
  )
}
