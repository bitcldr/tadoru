// The rules of a field that picks a shared key of the server: the names of its
// list, and the line under it. The component calls `t`, so this file gives keys
// of common.json and no English.
import type { TsigKeys } from "../../lib/api/tsig-keys.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The names of the list, after "No key": the keys of the server, then the name
// in the file and the name of the input where the keys do not hold them, each
// once. So the user can always pick the name of the file again. No read gives
// those two names alone.
export function keyNames(read: TsigKeys | undefined, value: unknown, input: string): string[] {
  const names = read?.keys.map((key) => key.name) ?? []
  for (const name of [String(value ?? ""), input]) if (name !== "" && !names.includes(name)) names.push(name)
  return names
}

// What a loaded list says under the field: the key file does not read, the
// server does not hold the picked key, or it holds no key at all. `warns` marks
// a line that says that something does not work.
export function keyNote({ keys, fault }: TsigKeys, input: string): (Phrase & { warns: boolean }) | null {
  if (fault !== null) return { key: "settings.sharedKey.fault", values: {}, warns: true }
  if (input !== "" && !keys.some((key) => key.name === input)) {
    return { key: "settings.sharedKey.notHeld", values: { name: input }, warns: true }
  }
  return keys.length === 0 ? { key: "settings.sharedKey.empty", values: {}, warns: false } : null
}
