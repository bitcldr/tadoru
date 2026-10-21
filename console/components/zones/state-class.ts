import type { StateWord } from "@/lib/zones/view"

// The class of a state color. A zone with no state color is gray: nothing is
// wrong, and nothing runs.
export const STATE_CLASS: Readonly<Record<NonNullable<StateWord["color"]>, string>> = {
  pine: "text-pine",
  crimson: "text-crimson",
  ochre: "text-ochre",
}
