// The text form of record data, as the server writes it: the words of a
// line, with the quotes and the escapes of each word read. The design is in
// docs/06-serve/03-record-fields.md.

// One word of the data. `raw` is the word as written, which a name keeps.
// `text` is the word with its quotes and escapes read, or null where its bytes
// are not UTF-8 text. A word of SVCB or HTTPS can pair a key and a quoted
// value, such as `dohpath="/dns-query{?dns}"`, as Word::paired of the server
// does: it is paired and not quoted, and its raw text holds the quotes.
export type DataWord = { raw: string; quoted: boolean; paired: boolean; text: string | null }

const ENCODER = new TextEncoder()
const DECODER = new TextDecoder("utf-8", { fatal: true })

// What separates two words, as the server reads a line: a space, a tab or a
// line end. Other white space, such as a no-break space, is part of a word.
const SEPARATOR = /[ \t\r\n]/

// The words of the data. A quoted string is one word. Null where the server
// reads the data in another way or refuses it: a quote that does not close, a
// word right after a quoted word with no space between them, a quote inside a
// plain word, a backslash at the end, and a backslash before one or two digits.
// With `paired`, for SVCB and HTTPS, a plain word that ends in `=` and a quoted
// value right after it are one word, as the server reads them.
export function dataWords(data: string, paired = false): DataWord[] | null {
  const words: DataWord[] = []
  let at = 0
  while (at < data.length) {
    if (SEPARATOR.test(data[at] ?? "")) {
      at += 1
      continue
    }
    const start = at
    const isQuoted = data[at] === '"'
    let inQuote = isQuoted
    let isPaired = false
    if (isQuoted) at += 1
    const bytes: number[] = []
    while (at < data.length) {
      const char = data[at] ?? ""
      if (inQuote && char === '"') {
        at += 1
        inQuote = false
        if (at < data.length && !SEPARATOR.test(data[at] ?? "")) return null
        break
      }
      if (!inQuote && SEPARATOR.test(char)) break
      if (!inQuote && char === '"') {
        if (!paired || !endsInEquals(data.slice(start, at))) return null
        at += 1
        inQuote = true
        isPaired = true
        continue
      }
      if (char === "\\") {
        const digits = /^\d{1,3}/.exec(data.slice(at + 1))?.[0]
        if (digits !== undefined) {
          if (digits.length < 3) return null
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
    if (inQuote) return null
    words.push({ raw: data.slice(start, at), quoted: isQuoted, paired: isPaired, text: textOf(bytes) })
  }
  return words
}

// True where a plain word ends in an `=` that no backslash escapes.
function endsInEquals(raw: string): boolean {
  // The `=` and the backslashes before it: an even count of them escape none.
  const tail = /\\*=$/.exec(raw)?.[0].length
  return tail !== undefined && tail % 2 === 1
}

function textOf(bytes: number[]): string | null {
  try {
    return DECODER.decode(new Uint8Array(bytes))
  } catch {
    return null
  }
}

// The longest string that a record holds, because its length is one byte.
export const MAX_STRING_BYTES = 255

// A string in quotes, as the server writes it (write_quoted): `"` as `\"`,
// `\` as `\\`, each printable ASCII byte and the space as it is, and each
// other byte of the UTF-8 text as `\DDD`.
export function quoted(text: string): string {
  let out = '"'
  for (const byte of ENCODER.encode(text)) {
    if (byte === 0x22) out += '\\"'
    else if (byte === 0x5c) out += "\\\\"
    else if (byte >= 0x20 && byte <= 0x7e) out += String.fromCharCode(byte)
    else out += `\\${String(byte).padStart(3, "0")}`
  }
  return `${out}"`
}

// The number of UTF-8 bytes of a string.
export function stringBytes(text: string): number {
  return ENCODER.encode(text).length
}

// A string cut into strings of 255 bytes at most. A cut never falls inside a
// character.
export function splitString(text: string): string[] {
  const parts: string[] = []
  let part = ""
  let bytes = 0
  for (const char of text) {
    const size = stringBytes(char)
    if (bytes + size > MAX_STRING_BYTES) {
      parts.push(part)
      part = ""
      bytes = 0
    }
    part += char
    bytes += size
  }
  parts.push(part)
  return parts
}
