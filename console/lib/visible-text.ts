// A text that another server wrote, with each character that the screen does not show as itself
// written as a visible escape. A DNS server can put a control character, a mark of text direction
// such as U+202E, a zero-width character or a line end into the text of an Extended DNS Error or
// into the words of a failure. Such a character can hide text, or turn the text around it. The DNS
// client shows these texts through this helper (docs/07-parity/04-tools.md, "The result").

// A control character (Cc) or an invisible format character (Cf), such as a zero-width space or a
// mark of text direction, as record-forms.ts and svc-params.ts of the zones find them.
const HIDDEN = /[\p{Cc}\p{Cf}]/gu

// The text with each hidden character as \u{XXXX}, in hexadecimal capitals, such as \u{202E} for
// the right-to-left override and \u{0} for NUL. Every other character stays.
export function visibleText(text: string): string {
  return text.replace(HIDDEN, (char) => `\\u{${(char.codePointAt(0) ?? 0).toString(16).toUpperCase()}}`)
}
