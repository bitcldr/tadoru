// A text of the interface as data: a key of common.json and its values. A
// helper in lib/ gives a Phrase, or a type that extends it, and the component
// calls `t(key, values)`. So lib/ gives no English (06-typescript-style.md).
export type Phrase = { key: string; values: Record<string, string | number> }
