// The text form of record data, as the server writes it: the words of a
// line, with the quotes and the escapes of each word read. The design is in
// docs/06-serve/03-record-fields.md.

// One word of the data. `raw` is the word as written, which a name keeps.
// `text` is the word with its quotes and escapes read, or null where its bytes
// are not UTF-8 text.
export type DataWord = { raw: string; quoted: boolean; text: string | null }

const ENCODER = new TextEncoder()
const DECODER = new TextDecoder("utf-8", { fatal: true })

// The words of the data. A quoted string is one word. Null where a quote
// does not close or a backslash ends the data.
export function dataWords(data: string): DataWord[] | null {
  const words: DataWord[] = []
  let at = 0
  while (at < data.length) {
    if (/\s/.test(data[at] ?? "")) {
      at += 1
      continue
    }
    const start = at
    const isQuoted = data[at] === '"'
    if (isQuoted) at += 1
    const bytes: number[] = []
    let closed = !isQuoted
    while (at < data.length) {
      const char = data[at] ?? ""
      if (isQuoted && char === '"') {
        at += 1
        closed = true
        break
      }
      if (!isQuoted && /\s/.test(char)) break
      if (char === "\\") {
        const digits = /^\d{3}/.exec(data.slice(at + 1))?.[0]
        if (digits !== undefined) {
          if (Number(digits) > 255) return null
          bytes.push(Number(digits))
          at += 4
          continue
        }
        const next = data.codePointAt(at + 1)
        if (next === undefined) return null
        const escaped = String.fromCodePoint(next)
        bytes.push(...ENCODER.encode(escaped))
        at += 1 + escaped.length
        continue
      }
      const point = data.codePointAt(at) ?? 0
      const whole = String.fromCodePoint(point)
      bytes.push(...ENCODER.encode(whole))
      at += whole.length
    }
    if (!closed) return null
    words.push({ raw: data.slice(start, at), quoted: isQuoted, text: textOf(bytes) })
  }
  return words
}

function textOf(bytes: number[]): string | null {
  try {
    return DECODER.decode(new Uint8Array(bytes))
  } catch {
    return null
  }
}
