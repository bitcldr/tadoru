import type { Phrase } from "./phrase.ts"

// The words for an account with few recovery codes, on its own page and on the overview.
export function fewCodesPhrase(left: number): Phrase {
  return left === 0 ? { key: "factor.noCodes", values: {} } : { key: "factor.fewCodes", values: { count: left } }
}
