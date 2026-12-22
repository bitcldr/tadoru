import type { ReactNode } from "react"

import { levelWord } from "@/features/server-log/lines"
import type { LogLevel } from "@/lib/api/logs"

// The color of the word of a level, and of the dot before it.
const MARK_CLASS = {
  crimson: { word: "text-crimson", dot: "bg-crimson" },
  ochre: { word: "text-ochre", dot: "bg-ochre" },
  muted: { word: "text-muted-foreground", dot: "border" },
} as const

// The level of a line: a dot and its word. The word carries the level, so the color is never alone.
export function LevelMark({ level, children }: { level: LogLevel; children: ReactNode }) {
  const { word, dot } = MARK_CLASS[levelWord(level).color]
  return (
    <span className={`inline-flex items-center gap-2 ${word}`}>
      <span aria-hidden="true" className={`size-2 shrink-0 rounded-full ${dot}`} />
      {children}
    </span>
  )
}
