import { useState } from "react"

import { type Roll, rollOf } from "@/lib/polling/roll"
import { cn } from "@/lib/utils"

type Shown = { value: string; order: number | undefined; previous: string | null; roll: Roll; turn: number }

// A figure that a poll reads again, such as a count or the time of the last
// read. When a poll gives a new value, the digits that changed roll to their
// new digits in 240 ms: up for a higher value, down for a lower one. The rest
// stays still, and a new shape swaps at once (rollOf in lib/polling/roll.ts).
// The first value does not roll, so a page that mounts its figures again,
// such as for a new range, shows them still. The figure shows only the values
// that the server gave, with no count between them.
//
// A figure whose text does not order as its value, such as the time of a
// read, gives `order`, such as the epoch milliseconds of the read. It then
// rolls only up, and swaps where its value went down or its text did, as at
// midnight.
//
// A screen reader reads the value alone, never the layers of the roll, and
// with no live region, so it does not speak at each poll. Under reduced
// motion, the motion rule of app/globals.css ends each roll at once.
export function RollingNumber({ value, order }: { value: string; order?: number }) {
  const [shown, setShown] = useState<Shown>({ value, order, previous: null, roll: { kind: "still" }, turn: 0 })
  // A new value from the props sets the roll during the render, so the old
  // value never shows for a frame.
  if (shown.value !== value) {
    const rose = order === undefined || shown.order === undefined ? undefined : order > shown.order
    setShown({ value, order, previous: shown.value, roll: rollOf(shown.value, value, rose), turn: shown.turn + 1 })
  }

  const { roll, previous, turn } = shown
  if (roll.kind !== "roll" || previous === null) return <span>{value}</span>

  const before = [...previous]
  const places = new Set(roll.places)
  return (
    <span>
      <span className="sr-only">{value}</span>
      {/* The layers are not selectable, so a copy of the figure gives the
          value once, from the text for a screen reader. */}
      <span aria-hidden="true" className="select-none">
        {[...value].map((char, index) =>
          places.has(index) ? (
            // The place clips its two layers with clip-path, which keeps
            // the baseline of the text, where overflow would move it. Both
            // layers mount with the turn, so each poll rolls them again.
            <span key={`${turn}:${index}`} className="relative inline-block [clip-path:inset(0)]">
              <span
                className={cn(
                  "animate-in inline-block duration-240 ease-out",
                  roll.up ? "slide-in-from-bottom" : "slide-in-from-top",
                )}
              >
                {char}
              </span>
              <span
                className={cn(
                  "animate-out fill-mode-forwards absolute inset-0 duration-240 ease-out",
                  roll.up ? "slide-out-to-top" : "slide-out-to-bottom",
                )}
              >
                {before[index]}
              </span>
            </span>
          ) : (
            <span key={`${turn}:${index}`}>{char}</span>
          ),
        )}
      </span>
    </span>
  )
}
