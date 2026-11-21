// Which characters of a figure roll when a poll gives it a new value
// (docs/02-monitor/01-polling.md). Only the characters that changed roll, so
// 12,481 -> 12,493 moves the last two digits and nothing else. The figures
// are text that the page formatted, such as a count, a share or a time of
// day, so the rule compares text and never parses a number.

// How a figure changes on the screen:
// - "still": nothing moves, as on the first value or the same value again.
// - "swap": the new text replaces the old at once, because its shape
//   changed, such as a new length or a new separator.
// - "roll": the digits at `places` roll to their new digits. Up for a higher
//   value, down for a lower one.
export type Roll = { kind: "still" } | { kind: "swap" } | { kind: "roll"; up: boolean; places: number[] }

const DIGIT = /^\p{Nd}$/u

// The roll from `previous` to `next`. The two texts have one shape when they
// have one length and the same character at each place that is not a digit.
// With one length, each digit keeps its place from the right too, as the
// units, the tens and so on. A new length swaps, because then the places of a
// number move. `places` counts from the left. The first digit that changed,
// from the left, says whether the value went up: two texts of one shape
// compare as their numbers do.
//
// A figure whose text does not order as its value, such as a time of day,
// gives `rose`: whether the value itself went up. It rolls only up, and only
// when the text went up too. So a clock that passes midnight, or a clock that
// moved back, swaps.
export function rollOf(previous: string | null, next: string, rose?: boolean): Roll {
  if (previous === null || previous === next) return { kind: "still" }
  const before = [...previous]
  const after = [...next]
  if (before.length !== after.length) return { kind: "swap" }
  const places: number[] = []
  for (const [index, char] of after.entries()) {
    const was = before[index] ?? ""
    if (char === was) continue
    if (!DIGIT.test(char) || !DIGIT.test(was)) return { kind: "swap" }
    places.push(index)
  }
  const first = places[0] ?? 0
  const up = (after[first] ?? "") > (before[first] ?? "")
  if (rose !== undefined && !(rose && up)) return { kind: "swap" }
  return { kind: "roll", up, places }
}
